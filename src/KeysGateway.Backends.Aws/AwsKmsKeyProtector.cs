using System.Diagnostics;
using System.Security.Cryptography;

using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;

using KeysGateway.Backends.Aws.Translations;
using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Aws;

/// <summary>
/// An <see cref="IKeyProtector"/> that wraps DEKs with an AWS KMS symmetric key (<c>Encrypt</c>/<c>Decrypt</c>,
/// <c>SYMMETRIC_DEFAULT</c>). The <see cref="ProtectionContext"/> is passed as the KMS encryption context, so it is
/// bound to the ciphertext as additional authenticated data and recorded in CloudTrail.
/// </summary>
/// <remarks>
/// <para><b>Key pinning.</b> <see cref="WrapAsync"/> records the full key ARN returned by KMS, and
/// <see cref="UnwrapAsync"/> passes it as <c>KeyId</c> to <c>Decrypt</c>, so a ciphertext is only ever decrypted with the
/// key that produced it. Unwrap also refuses any key other than the configured one (resolved to its ARN once with
/// <c>DescribeKey</c>) and <see cref="AwsKmsProtectorOptions.AllowedKeyArns"/>: a record naming another KMS key the role
/// can use, for example one an attacker granted from another account, is not decrypted.</para>
/// <para><b>Failures.</b> When KMS refuses to decrypt (invalid ciphertext or context, wrong or missing key, key disabled,
/// pending deletion or otherwise in an invalid state, access denied), <see cref="UnwrapAsync"/> throws
/// <see cref="CryptographicException"/>, which the core treats as an integrity failure. Throttling, service errors,
/// network failures and timeouts throw <see cref="StorageUnavailableException"/>. Messages name only the operation and
/// the AWS error code.</para>
/// <para><b>KEK safety.</b> <see cref="CheckHealthAsync"/> reports <see cref="BackendHealthStatus.Unsafe"/>
/// when the key is not <c>Enabled</c> (for example pending deletion or disabled), is not a symmetric
/// <c>ENCRYPT_DECRYPT</c> key, or has imported material that expires. The operator must additionally configure the key
/// policy to deny <c>kms:ScheduleKeyDeletion</c> and <c>kms:DisableKey</c> to the gateway's roles (and ideally to all
/// but a break-glass administrator). The gateway cannot verify the key policy with its data-plane permissions, so this
/// check does not cover it.</para>
/// <para>Plaintext buffers created by this class are zeroed after use. Copies made inside the AWS SDK and the HTTP
/// stack cannot be controlled (see the threat model).</para>
/// </remarks>
public sealed class AwsKmsKeyProtector : IKeyProtector, IBackendHealthCheck, IDisposable
{
    /// <summary>The provider name recorded in wrapped keys.</summary>
    public const string ProviderName = "aws-kms";

    /// <summary>The wrapping algorithm recorded in wrapped keys.</summary>
    public const string Algorithm = "SYMMETRIC_DEFAULT";

    /// <summary>The largest DEK KMS Encrypt accepts with a symmetric key, in bytes.</summary>
    public const int MaxPlaintextLength = 4096;

    private const string Service = "AWS KMS"; // fixed text: product name, a placeholder value
    private const int SdkRequestTimeoutSeconds = 3;

    private static readonly ProtectorCapabilities ProtectorCaps = new(
        ProviderName, MaxPlaintextLength, WrapsLocally: false, BindsContext: true, IsProductionGrade: true);

    private readonly AwsKmsProtectorOptions options;
    private readonly IAmazonKeyManagementService client;
    private readonly bool ownsClient;
    private readonly ILogger logger;
    private Task<HashSet<string>>? allowedKeys;

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsKmsKeyProtector"/> class with credentials from the AWS SDK
    /// default chain.
    /// </summary>
    /// <param name="options">The options.</param>
    public AwsKmsKeyProtector(AwsKmsProtectorOptions options)
        : this(options, CreateClient(options ?? throw new ArgumentNullException(nameof(options)), credentials: null), ownsClient: true)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AwsKmsKeyProtector"/> class with explicit credentials.</summary>
    /// <param name="options">The options.</param>
    /// <param name="credentials">The credentials, for example from a custom provider.</param>
    public AwsKmsKeyProtector(AwsKmsProtectorOptions options, AWSCredentials credentials)
        : this(options, CreateClient(options ?? throw new ArgumentNullException(nameof(options)), credentials ?? throw new ArgumentNullException(nameof(credentials))), ownsClient: true)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsKmsKeyProtector"/> class over an existing client, which the
    /// protector does not dispose. Used for tests and custom endpoints.
    /// </summary>
    /// <param name="options">The options. <see cref="AwsKmsProtectorOptions.Region"/> is informational here.</param>
    /// <param name="client">The KMS client.</param>
    public AwsKmsKeyProtector(AwsKmsProtectorOptions options, IAmazonKeyManagementService client)
        : this(options, client, ownsClient: false)
    {
    }

    private AwsKmsKeyProtector(AwsKmsProtectorOptions options, IAmazonKeyManagementService client, bool ownsClient)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(client);
        Validate(options);
        this.options = options;
        this.client = client;
        this.ownsClient = ownsClient;
        logger = options.Logger;
    }

    /// <inheritdoc/>
    public ProtectorCapabilities Capabilities => ProtectorCaps;

    /// <inheritdoc/>
    public async Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (dek.Length is 0 or > MaxPlaintextLength)
        {
            throw new ArgumentException(AwsMessages.KmsDataKeyLength.Filled(MaxPlaintextLength), nameof(dek));
        }

        byte[] plaintext = GC.AllocateArray<byte>(dek.Length, pinned: true);
        try
        {
            dek.Span.CopyTo(plaintext);
            using MemoryStream stream = new(plaintext, writable: false);
            EncryptRequest request = new()
            {
                KeyId = options.KeyId,
                Plaintext = stream,
                EncryptionContext = Context(context),
                EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
            };

            EncryptResponse response = await CallAsync("Encrypt", request, options.KeyId, t => client.EncryptAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            if (response.CiphertextBlob is not { Length: > 0 } blob)
            {
                throw new StorageUnavailableException(AwsMessages.KmsEmptyCiphertext.CurrentValue);
            }

            string keyId = string.IsNullOrEmpty(response.KeyId) ? options.KeyId : response.KeyId;
            return new WrappedKey(ProviderName, keyId, Algorithm, blob.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // The configured key as an ARN plus AllowedKeyArns; resolved once (a failed resolution is retried on the next call).
    private Task<HashSet<string>> AllowedKeysAsync(CancellationToken ct)
    {
        Task<HashSet<string>>? current = allowedKeys;
        if (current is null || current.IsFaulted || current.IsCanceled)
        {
            current = ResolveAllowedKeysAsync(ct);
            allowedKeys = current;
        }

        return current;
    }

    private async Task<HashSet<string>> ResolveAllowedKeysAsync(CancellationToken ct)
    {
        HashSet<string> allowed = new(options.AllowedKeyArns, StringComparer.Ordinal);
        if (options.KeyId.StartsWith("arn:", StringComparison.Ordinal) && options.KeyId.Contains(":key/", StringComparison.Ordinal))
        {
            allowed.Add(options.KeyId);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAwsKmsKeyIsArn(options.KeyId, string.Join(", ", allowed.Order(StringComparer.Ordinal)));
            }

            return allowed;
        }

        DescribeKeyRequest request = new() { KeyId = options.KeyId };
        DescribeKeyResponse response = await CallAsync("DescribeKey", request, options.KeyId, t => client.DescribeKeyAsync(request, t), MapUnwrapFailure, ct).ConfigureAwait(false);
        string arn = response.KeyMetadata?.Arn ?? throw new CryptographicException(AwsMessages.KmsNoKeyArn.CurrentValue);
        allowed.Add(arn);
        if (logger.IsEnabled(LogLevel.Debug))
        {
            logger.LogAwsKmsKeyResolved(options.KeyId, arn, string.Join(", ", allowed.Order(StringComparer.Ordinal)));
        }

        return allowed;
    }

    /// <inheritdoc/>
    public async Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);
        if (!string.Equals(wrapped.ProviderName, ProviderName, StringComparison.Ordinal))
        {
            logger.LogAwsKmsUnwrapMalformed("other-provider", wrapped.ProviderName, wrapped.Algorithm, wrapped.Ciphertext.Length);
            throw new CryptographicException(AwsMessages.KmsWrappedKeyFromOtherProvider.CurrentValue);
        }

        if (!string.Equals(wrapped.Algorithm, Algorithm, StringComparison.Ordinal) || string.IsNullOrEmpty(wrapped.KeyId) || wrapped.Ciphertext.IsEmpty)
        {
            logger.LogAwsKmsUnwrapMalformed("malformed", wrapped.ProviderName, wrapped.Algorithm, wrapped.Ciphertext.Length);
            throw new CryptographicException(AwsMessages.KmsWrappedKeyMalformed.CurrentValue);
        }

        HashSet<string> allowed = await AllowedKeysAsync(cancellationToken).ConfigureAwait(false);
        if (!allowed.Contains(wrapped.KeyId))
        {
            logger.LogAwsKmsUnwrapKeyRefused(wrapped.KeyId, nameof(AwsKmsProtectorOptions.AllowedKeyArns));
            throw new CryptographicException(AwsMessages.KmsWrappedKeyOtherKey.CurrentValue);
        }

        logger.LogAwsKmsUnwrapKeyAllowed(wrapped.KeyId);

        using MemoryStream ciphertext = new(wrapped.Ciphertext.ToArray(), writable: false);
        DecryptRequest request = new()
        {
            CiphertextBlob = ciphertext,
            KeyId = wrapped.KeyId,
            EncryptionContext = Context(context),
            EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
        };

        DecryptResponse response = await CallAsync("Decrypt", request, wrapped.KeyId, t => client.DecryptAsync(request, t), MapUnwrapFailure, cancellationToken).ConfigureAwait(false);
        MemoryStream? plaintext = response.Plaintext;
        if (plaintext is null)
        {
            throw new CryptographicException(AwsMessages.KmsNoPlaintext.CurrentValue);
        }

        try
        {
            int length = checked((int)plaintext.Length);
            if (length is 0 or > MaxPlaintextLength)
            {
                throw new CryptographicException(AwsMessages.KmsDataKeyUnexpectedLength.CurrentValue);
            }

            return KeyMaterial.Create(length, destination =>
            {
                plaintext.Position = 0;
                plaintext.ReadExactly(destination);
            });
        }
        finally
        {
            Zero(plaintext);
        }
    }

    /// <inheritdoc/>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        string component = $"aws-kms:{options.KeyId}";
        DescribeKeyRequest request = new() { KeyId = options.KeyId };
        KeyMetadata? metadata;
        long start = Stopwatch.GetTimestamp();
        try
        {
            DescribeKeyResponse response = await CallAsync("DescribeKey", request, options.KeyId, t => client.DescribeKeyAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            metadata = response.KeyMetadata;
        }
        catch (StorageUnavailableException ex) when (ex.InnerException is NotFoundException)
        {
            logger.LogAwsKmsHealthFailed(options.KeyId, nameof(BackendHealthStatus.Unsafe), "not-found", AwsErrors.ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Unsafe, component, [AwsMessages.KmsKeyNotFound.CurrentValue]);
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogAwsKmsHealthFailed(options.KeyId, nameof(BackendHealthStatus.Degraded), "unavailable", AwsErrors.ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]);
        }

        if (metadata is null)
        {
            logger.LogAwsKmsHealthFailed(options.KeyId, nameof(BackendHealthStatus.Degraded), "no-metadata", AwsErrors.ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Degraded, component, [AwsMessages.KmsNoKeyMetadata.CurrentValue]);
        }

        List<string> problems = [];
        if (metadata.KeyState != KeyState.Enabled)
        {
            problems.Add(AwsMessages.KmsKeyStateWrong.Filled(metadata.KeyState?.Value ?? AwsMessages.UnknownValue.CurrentValue, KeyState.Enabled.Value));
        }

        if (metadata.KeyUsage != KeyUsageType.ENCRYPT_DECRYPT)
        {
            problems.Add(AwsMessages.KmsKeyUsageWrong.Filled(metadata.KeyUsage?.Value ?? AwsMessages.UnknownValue.CurrentValue, KeyUsageType.ENCRYPT_DECRYPT.Value));
        }

        if (metadata.KeySpec != KeySpec.SYMMETRIC_DEFAULT)
        {
            problems.Add(AwsMessages.KmsKeySpecWrong.Filled(metadata.KeySpec?.Value ?? AwsMessages.UnknownValue.CurrentValue, KeySpec.SYMMETRIC_DEFAULT.Value));
        }

        if (metadata.ExpirationModel == ExpirationModelType.KEY_MATERIAL_EXPIRES)
        {
            problems.Add(AwsMessages.KmsKeyMaterialExpires.CurrentValue);
        }

        BackendHealthStatus status = problems.Count == 0 ? BackendHealthStatus.Healthy : BackendHealthStatus.Unsafe;
        if (logger.IsEnabled(LogLevel.Debug))
        {
            logger.LogAwsKmsHealth(
                options.KeyId,
                status.ToString(),
                metadata.KeyState?.Value ?? string.Empty,
                metadata.KeyUsage?.Value ?? string.Empty,
                metadata.KeySpec?.Value ?? string.Empty,
                metadata.ExpirationModel?.Value ?? string.Empty,
                problems.Count,
                AwsErrors.ElapsedMs(start));
        }

        return new BackendHealth(status, component, problems);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (ownsClient)
        {
            client.Dispose();
        }
    }

    private static void Validate(AwsKmsProtectorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Region))
        {
            throw new ArgumentException(AwsMessages.RegionRequired.CurrentValue, nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.KeyId))
        {
            throw new ArgumentException(AwsMessages.KmsKeyIdRequired.CurrentValue, nameof(options));
        }

        if (options.OperationTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentException(AwsMessages.OperationTimeoutNotPositive.CurrentValue, nameof(options));
        }

        if (options.MaxErrorRetry < 0)
        {
            throw new ArgumentException(AwsMessages.RetryCountNegative.CurrentValue, nameof(options));
        }
    }

    private static AmazonKeyManagementServiceClient CreateClient(AwsKmsProtectorOptions options, AWSCredentials? credentials)
    {
        Validate(options);
        AmazonKeyManagementServiceConfig config = new()
        {
            RegionEndpoint = RegionEndpoint.GetBySystemName(options.Region),
            Timeout = TimeSpan.FromSeconds(Math.Min(SdkRequestTimeoutSeconds, options.OperationTimeout.TotalSeconds)),
            MaxErrorRetry = options.MaxErrorRetry,
        };
        return credentials is null ? new AmazonKeyManagementServiceClient(config) : new AmazonKeyManagementServiceClient(credentials, config);
    }

    private static Dictionary<string, string> Context(ProtectionContext context)
    {
        Dictionary<string, string> pairs = new(StringComparer.Ordinal);
        foreach (KeyValuePair<string, string> pair in context.ToPairs())
        {
            pairs.Add(pair.Key, pair.Value);
        }

        return pairs;
    }

    private static void Zero(MemoryStream stream)
    {
        if (stream.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
        {
            CryptographicOperations.ZeroMemory(segment.Array);
        }
        else if (stream.CanWrite && stream.CanSeek)
        {
            int length = checked((int)stream.Length);
            stream.Position = 0;
            stream.Write(new byte[length]);
        }
    }

    private static bool IsTransient(AmazonServiceException ex)
        => AwsErrors.IsThrottling(ex) || AwsErrors.IsServerError(ex)
        || ex is KeyUnavailableException or DependencyTimeoutException or KMSInternalException;

    private static Exception MapWrapFailure(string operation, AmazonServiceException ex)
        => new StorageUnavailableException(AwsErrors.Describe(Service, operation, ex), ex);

    private static Exception MapUnwrapFailure(string operation, AmazonServiceException ex)
    {
        if (IsTransient(ex))
        {
            return new StorageUnavailableException(AwsErrors.Describe(Service, operation, ex), ex);
        }

        bool refused = AwsErrors.IsAccessDenied(ex)
            || ex is InvalidCiphertextException or IncorrectKeyException or KMSInvalidStateException or DisabledException
                or NotFoundException or InvalidKeyUsageException or InvalidGrantTokenException or InvalidArnException;
        return refused
            ? new CryptographicException(AwsMessages.KmsRefusedUnwrap.Filled(AwsErrors.SafeCode(ex)), ex)
            : new StorageUnavailableException(AwsErrors.Describe(Service, operation, ex), ex);
    }

    /// <summary>Describes a request for Trace logs: parameter names and non-secret values; plaintext and ciphertext only as lengths.</summary>
    private static string DescribeRequest(AmazonWebServiceRequest request, int maxErrorRetry) => request switch
    {
        EncryptRequest r => Invariant($"KeyId={r.KeyId}, EncryptionAlgorithm={r.EncryptionAlgorithm}, EncryptionContext=[{DescribeContext(r.EncryptionContext)}], PlaintextLength={r.Plaintext?.Length ?? 0}, MaxErrorRetry={maxErrorRetry}"), // fixed text: AWS parameter names
        DecryptRequest r => Invariant($"KeyId={r.KeyId}, EncryptionAlgorithm={r.EncryptionAlgorithm}, EncryptionContext=[{DescribeContext(r.EncryptionContext)}], CiphertextBlobLength={r.CiphertextBlob?.Length ?? 0}, MaxErrorRetry={maxErrorRetry}"), // fixed text: AWS parameter names
        DescribeKeyRequest r => Invariant($"KeyId={r.KeyId}, MaxErrorRetry={maxErrorRetry}"), // fixed text: AWS parameter names
        _ => request.GetType().Name,
    };

    /// <summary>Describes a response for Trace logs; plaintext and ciphertext only as lengths.</summary>
    private static string DescribeResponse(object response) => response switch
    {
        EncryptResponse r => Invariant($"KeyId={r.KeyId}, EncryptionAlgorithm={r.EncryptionAlgorithm}, CiphertextBlobLength={r.CiphertextBlob?.Length ?? 0}"), // fixed text: AWS field names
        DecryptResponse r => Invariant($"KeyId={r.KeyId}, EncryptionAlgorithm={r.EncryptionAlgorithm}, PlaintextLength={r.Plaintext?.Length ?? 0}"), // fixed text: AWS field names
        DescribeKeyResponse r => Invariant($"Arn={r.KeyMetadata?.Arn}, KeyState={r.KeyMetadata?.KeyState}, KeyUsage={r.KeyMetadata?.KeyUsage}, KeySpec={r.KeyMetadata?.KeySpec}, ExpirationModel={r.KeyMetadata?.ExpirationModel}"), // fixed text: AWS field names
        _ => response.GetType().Name,
    };

    private static string DescribeContext(Dictionary<string, string>? context)
        => context is null ? string.Empty : string.Join(",", context.Select(pair => pair.Key + "=" + pair.Value));

    private static string Invariant(FormattableString value) => FormattableString.Invariant(value);

    private async Task<T> CallAsync<T>(
        string operation,
        AmazonWebServiceRequest request,
        string target,
        Func<CancellationToken, Task<T>> call,
        Func<string, AmazonServiceException, Exception> map,
        CancellationToken cancellationToken)
    {
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogAwsRequest(Service, operation, DescribeRequest(request, options.MaxErrorRetry));
        }

        long start = Stopwatch.GetTimestamp();
        try
        {
            T response = await AwsErrors.WithDeadlineAsync(Service, operation, options.OperationTimeout, call, cancellationToken).ConfigureAwait(false);
            AwsErrors.LogSucceeded(logger, Service, operation, target, start, response);
            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogAwsResponse(Service, operation, DescribeResponse(response!));
            }

            return response;
        }
        catch (AmazonServiceException ex)
        {
            Exception mapped = map(operation, ex);
            AwsErrors.LogFailed(logger, Service, operation, target, start, ex, mapped.GetType().Name);
            throw mapped;
        }
        catch (StorageUnavailableException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogAwsCallTimedOut(Service, operation, target, options.OperationTimeout.TotalMilliseconds);
            throw;
        }
        catch (Exception ex) when (AwsErrors.IsTransport(ex))
        {
            logger.LogAwsCallUnreachable(Service, operation, target, ex.GetType().Name, AwsErrors.ElapsedMs(start));
            throw new StorageUnavailableException(AwsMessages.ServiceUnreachable.Filled(Service, operation), ex);
        }
    }
}
