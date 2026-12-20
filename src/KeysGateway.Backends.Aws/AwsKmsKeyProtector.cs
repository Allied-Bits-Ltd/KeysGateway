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
/// <para><b>Key pinning.</b> The configured key is resolved to its ARN once (with <c>DescribeKey</c> for an alias, at the
/// first health check or the first wrap or unwrap). <see cref="WrapAsync"/> encrypts with that ARN, not the alias, and
/// refuses a result that names any other key, so a principal who can move the alias cannot redirect new data keys to a
/// key of their own; <see cref="CheckHealthAsync"/> reports <see cref="BackendHealthStatus.Unsafe"/> when the alias no
/// longer names the resolved key (restart the gateway to use the new key), and checks the state of the resolved key, not
/// of the alias's new target. Wrap records the full key ARN, and
/// <see cref="UnwrapAsync"/> passes it as <c>KeyId</c> to <c>Decrypt</c>, so a ciphertext is only ever decrypted with
/// the key that produced it. Unwrap also refuses any key other than the resolved one and
/// <see cref="AwsKmsProtectorOptions.AllowedKeyArns"/>: a record naming another KMS key the role can use, for example one
/// an attacker granted from another account, is not decrypted.</para>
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
    private Task<KeySet>? keys;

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

        // Encrypt with the resolved ARN, never the alias: moving the alias must not redirect new data keys.
        KeySet resolved = await KeysAsync(cancellationToken).ConfigureAwait(false);
        byte[] plaintext = GC.AllocateArray<byte>(dek.Length, pinned: true);
        try
        {
            dek.Span.CopyTo(plaintext);
            using MemoryStream stream = new(plaintext, writable: false);
            EncryptRequest request = new()
            {
                KeyId = resolved.Arn,
                Plaintext = stream,
                EncryptionContext = Context(context),
                EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
            };

            EncryptResponse response = await CallAsync("Encrypt", request, resolved.Arn, t => client.EncryptAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            if (response.CiphertextBlob is not { Length: > 0 } blob)
            {
                throw new StorageUnavailableException(AwsMessages.KmsEmptyCiphertext.CurrentValue);
            }

            string keyId = string.IsNullOrEmpty(response.KeyId) ? resolved.Arn : response.KeyId;
            if (!string.Equals(keyId, resolved.Arn, StringComparison.Ordinal))
            {
                // A wrapped key the gateway would not unwrap: never store it.
                logger.LogAwsKmsWrapKeyRefused(keyId, resolved.Arn);
                throw new CryptographicException(AwsMessages.KmsWrapOtherKey.CurrentValue);
            }

            return new WrappedKey(ProviderName, keyId, Algorithm, blob.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // The configured key as an ARN, plus AllowedKeyArns for unwrap; resolved once (a failed resolution is retried on the
    // next call).
    private Task<KeySet> KeysAsync(CancellationToken ct)
    {
        Task<KeySet>? current = keys;
        if (current is null || current.IsFaulted || current.IsCanceled)
        {
            current = ResolveKeysAsync(ct);
            keys = current;
        }

        return current;
    }

    private async Task<KeySet> ResolveKeysAsync(CancellationToken ct)
    {
        if (IsKeyArn(options.KeyId))
        {
            KeySet configured = Pin(options.KeyId);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAwsKmsKeyIsArn(options.KeyId, string.Join(", ", configured.Allowed.Order(StringComparer.Ordinal)));
            }

            return configured;
        }

        DescribeKeyRequest request = new() { KeyId = options.KeyId };
        DescribeKeyResponse response = await CallAsync("DescribeKey", request, options.KeyId, t => client.DescribeKeyAsync(request, t), MapUnwrapFailure, ct).ConfigureAwait(false);
        string arn = response.KeyMetadata?.Arn ?? throw new CryptographicException(AwsMessages.KmsNoKeyArn.CurrentValue);
        KeySet resolved = Pin(arn);
        if (logger.IsEnabled(LogLevel.Debug))
        {
            logger.LogAwsKmsKeyResolved(options.KeyId, arn, string.Join(", ", resolved.Allowed.Order(StringComparer.Ordinal)));
        }

        return resolved;
    }

    private KeySet Pin(string arn) => new(arn, new HashSet<string>(options.AllowedKeyArns.Append(arn), StringComparer.Ordinal));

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

        HashSet<string> allowed = (await KeysAsync(cancellationToken).ConfigureAwait(false)).Allowed;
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
    /// <remarks>
    /// The state checks apply to the pinned key, the one that wraps new data keys. When the configured alias names
    /// another key, the moved alias is reported and the pinned key is described by its ARN.
    /// </remarks>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        string component = $"aws-kms:{options.KeyId}";
        long start = Stopwatch.GetTimestamp();
        (KeyMetadata? metadata, BackendHealth? failure) = await DescribeForHealthAsync(options.KeyId, component, start, cancellationToken).ConfigureAwait(false);
        if (failure is not null)
        {
            return failure;
        }

        List<string> problems = [];
        if (!string.IsNullOrEmpty(metadata!.Arn))
        {
            // The first successful check pins the key (start-up runs one); later checks compare against the pin, so an
            // alias moved to another key is reported.
            Task<KeySet> candidate = Task.FromResult(Pin(IsKeyArn(options.KeyId) ? options.KeyId : metadata.Arn));
            Task<KeySet>? existing = keys;
            if (existing is null || existing.IsFaulted || existing.IsCanceled)
            {
                _ = Interlocked.CompareExchange(ref keys, candidate, existing);
            }

            Task<KeySet> pinnedTask = keys ?? candidate;
            if (pinnedTask.IsCompletedSuccessfully)
            {
                KeySet pinned = await pinnedTask.ConfigureAwait(false);
                if (!string.Equals(pinned.Arn, metadata.Arn, StringComparison.Ordinal))
                {
                    logger.LogAwsKmsKeyMoved(options.KeyId, metadata.Arn, pinned.Arn);
                    problems.Add(AwsMessages.KmsKeyMoved.Filled(options.KeyId, metadata.Arn, pinned.Arn));

                    // Wrap keeps using the pinned key: its state is what matters, not the state of the alias's new target.
                    logger.LogAwsKmsHealthPinnedKey(options.KeyId, pinned.Arn);
                    (metadata, failure) = await DescribeForHealthAsync(pinned.Arn, component, start, cancellationToken).ConfigureAwait(false);
                    if (failure is not null)
                    {
                        return new BackendHealth(BackendHealthStatus.Unsafe, component, [.. problems, .. failure.Problems]);
                    }
                }
            }
        }

        if (metadata!.KeyState != KeyState.Enabled)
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

    private async Task<(KeyMetadata? Metadata, BackendHealth? Failure)> DescribeForHealthAsync(string keyId, string component, long start, CancellationToken cancellationToken)
    {
        DescribeKeyRequest request = new() { KeyId = keyId };
        try
        {
            DescribeKeyResponse response = await CallAsync("DescribeKey", request, keyId, t => client.DescribeKeyAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            if (response.KeyMetadata is { } metadata)
            {
                return (metadata, null);
            }

            logger.LogAwsKmsHealthFailed(keyId, nameof(BackendHealthStatus.Degraded), "no-metadata", AwsErrors.ElapsedMs(start));
            return (null, new BackendHealth(BackendHealthStatus.Degraded, component, [AwsMessages.KmsNoKeyMetadata.CurrentValue]));
        }
        catch (StorageUnavailableException ex) when (AwsErrors.ErrorCodeOf(ex) is nameof(NotFoundException))
        {
            logger.LogAwsKmsHealthFailed(keyId, nameof(BackendHealthStatus.Unsafe), "not-found", AwsErrors.ElapsedMs(start));
            return (null, new BackendHealth(BackendHealthStatus.Unsafe, component, [AwsMessages.KmsKeyNotFound.CurrentValue]));
        }
        catch (StorageUnavailableException ex) when (AwsErrors.WasAccessDenied(ex))
        {
            // Without DescribeKey the KEK safety checks cannot run: fail closed, as the Azure protector does.
            logger.LogAwsKmsHealthFailed(keyId, nameof(BackendHealthStatus.Unsafe), "access-denied", AwsErrors.ElapsedMs(start));
            return (null, new BackendHealth(BackendHealthStatus.Unsafe, component, [ex.Message]));
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogAwsKmsHealthFailed(keyId, nameof(BackendHealthStatus.Degraded), "unavailable", AwsErrors.ElapsedMs(start));
            return (null, new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]));
        }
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

    private static bool IsKeyArn(string keyId) => keyId.StartsWith("arn:", StringComparison.Ordinal) && keyId.Contains(":key/", StringComparison.Ordinal);

    private static AmazonKeyManagementServiceClient CreateClient(AwsKmsProtectorOptions options, AWSCredentials? credentials)
    {
        Validate(options);
        AmazonKeyManagementServiceConfig config = new()
        {
            // AWS_ENDPOINT_URL(_KMS) or endpoint_url in the shared config file must not redirect Encrypt requests, which
            // carry plaintext data keys. Tests and emulators pass a client of their own.
            IgnoreConfiguredEndpointUrls = true,
            RegionEndpoint = RegionEndpoint.GetBySystemName(options.Region),
            Timeout = TimeSpan.FromSeconds(Math.Min(SdkRequestTimeoutSeconds, options.OperationTimeout.TotalSeconds)),
            MaxErrorRetry = options.MaxErrorRetry,
        };
        if (credentials is null)
        {
            AwsConfiguredEndpoints.ThrowIfConfigured();
            return new AmazonKeyManagementServiceClient(config);
        }

        return new AmazonKeyManagementServiceClient(credentials, config);
    }

    /// <summary>The configured key's ARN and the keys unwrap accepts.</summary>
    /// <param name="Arn">The configured key, as a key ARN.</param>
    /// <param name="Allowed">The configured key and <see cref="AwsKmsProtectorOptions.AllowedKeyArns"/>.</param>
    private sealed record KeySet(string Arn, HashSet<string> Allowed);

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

    // No mapped exception carries the SDK exception: see AwsErrors.Unavailable.
    private static Exception MapWrapFailure(string operation, AmazonServiceException ex)
        => AwsErrors.Unavailable(AwsErrors.Describe(Service, operation, ex), ex);

    private static Exception MapUnwrapFailure(string operation, AmazonServiceException ex)
    {
        if (IsTransient(ex))
        {
            return AwsErrors.Unavailable(AwsErrors.Describe(Service, operation, ex), ex);
        }

        bool refused = AwsErrors.IsAccessDenied(ex)
            || ex is InvalidCiphertextException or IncorrectKeyException or KMSInvalidStateException or DisabledException
                or NotFoundException or InvalidKeyUsageException or InvalidGrantTokenException or InvalidArnException;
        return refused
            ? new CryptographicException(AwsMessages.KmsRefusedUnwrap.Filled(AwsErrors.SafeCode(ex)))
            : AwsErrors.Unavailable(AwsErrors.Describe(Service, operation, ex), ex);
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
#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
            throw new StorageUnavailableException(AwsMessages.ServiceUnreachable.Filled(Service, operation));
#pragma warning restore MA0054
        }
    }
}
