using System.Security.Cryptography;

using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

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

    private const string Service = "AWS KMS";
    private const int SdkRequestTimeoutSeconds = 3;

    private static readonly ProtectorCapabilities ProtectorCaps = new(
        ProviderName, MaxPlaintextLength, WrapsLocally: false, BindsContext: true, IsProductionGrade: true);

    private readonly AwsKmsProtectorOptions options;
    private readonly IAmazonKeyManagementService client;
    private readonly bool ownsClient;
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
        ArgumentNullException.ThrowIfNull(client);
        Validate(options);
        this.options = options;
        this.client = client;
        this.ownsClient = ownsClient;
    }

    /// <inheritdoc/>
    public ProtectorCapabilities Capabilities => ProtectorCaps;

    /// <inheritdoc/>
    public async Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (dek.Length is 0 or > MaxPlaintextLength)
        {
            throw new ArgumentException("The data key must be 1 to 4096 bytes.", nameof(dek));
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

            EncryptResponse response = await CallAsync("Encrypt", t => client.EncryptAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            if (response.CiphertextBlob is not { Length: > 0 } blob)
            {
                throw new StorageUnavailableException($"{Service} returned an empty ciphertext for Encrypt.");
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
            return allowed;
        }

        DescribeKeyRequest request = new() { KeyId = options.KeyId };
        DescribeKeyResponse response = await CallAsync("DescribeKey", t => client.DescribeKeyAsync(request, t), MapUnwrapFailure, ct).ConfigureAwait(false);
        allowed.Add(response.KeyMetadata?.Arn ?? throw new CryptographicException($"{Service} returned no key ARN for DescribeKey."));
        return allowed;
    }

    /// <inheritdoc/>
    public async Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);
        if (!string.Equals(wrapped.ProviderName, ProviderName, StringComparison.Ordinal))
        {
            throw new CryptographicException("The wrapped key was not produced by AWS KMS.");
        }

        if (!string.Equals(wrapped.Algorithm, Algorithm, StringComparison.Ordinal) || string.IsNullOrEmpty(wrapped.KeyId) || wrapped.Ciphertext.IsEmpty)
        {
            throw new CryptographicException("The wrapped key is malformed or uses an unsupported algorithm.");
        }

        HashSet<string> allowed = await AllowedKeysAsync(cancellationToken).ConfigureAwait(false);
        if (!allowed.Contains(wrapped.KeyId))
        {
            throw new CryptographicException("The wrapped key names a KMS key that is not configured for this backend.");
        }

        using MemoryStream ciphertext = new(wrapped.Ciphertext.ToArray(), writable: false);
        DecryptRequest request = new()
        {
            CiphertextBlob = ciphertext,
            KeyId = wrapped.KeyId,
            EncryptionContext = Context(context),
            EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
        };

        DecryptResponse response = await CallAsync("Decrypt", t => client.DecryptAsync(request, t), MapUnwrapFailure, cancellationToken).ConfigureAwait(false);
        MemoryStream? plaintext = response.Plaintext;
        if (plaintext is null)
        {
            throw new CryptographicException($"{Service} returned no plaintext for Decrypt.");
        }

        try
        {
            int length = checked((int)plaintext.Length);
            if (length is 0 or > MaxPlaintextLength)
            {
                throw new CryptographicException($"{Service} returned a data key of unexpected length.");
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
        try
        {
            DescribeKeyResponse response = await CallAsync("DescribeKey", t => client.DescribeKeyAsync(request, t), MapWrapFailure, cancellationToken).ConfigureAwait(false);
            metadata = response.KeyMetadata;
        }
        catch (StorageUnavailableException ex) when (ex.InnerException is NotFoundException)
        {
            return new BackendHealth(BackendHealthStatus.Unsafe, component, ["The KMS key does not exist or is not visible to the gateway."]);
        }
        catch (StorageUnavailableException ex)
        {
            return new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]);
        }

        if (metadata is null)
        {
            return new BackendHealth(BackendHealthStatus.Degraded, component, [$"{Service} returned no key metadata for DescribeKey."]);
        }

        List<string> problems = [];
        if (metadata.KeyState != KeyState.Enabled)
        {
            problems.Add($"The KMS key is in state '{metadata.KeyState?.Value ?? "unknown"}'; it must be Enabled.");
        }

        if (metadata.KeyUsage != KeyUsageType.ENCRYPT_DECRYPT)
        {
            problems.Add($"The KMS key usage is '{metadata.KeyUsage?.Value ?? "unknown"}'; it must be ENCRYPT_DECRYPT.");
        }

        if (metadata.KeySpec != KeySpec.SYMMETRIC_DEFAULT)
        {
            problems.Add($"The KMS key spec is '{metadata.KeySpec?.Value ?? "unknown"}'; it must be SYMMETRIC_DEFAULT.");
        }

        if (metadata.ExpirationModel == ExpirationModelType.KEY_MATERIAL_EXPIRES)
        {
            problems.Add("The KMS key has imported key material that expires; when it expires every wrapped key becomes unusable.");
        }

        return new BackendHealth(problems.Count == 0 ? BackendHealthStatus.Healthy : BackendHealthStatus.Unsafe, component, problems);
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
            throw new ArgumentException("The AWS Region is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.KeyId))
        {
            throw new ArgumentException("The KMS key identifier is required.", nameof(options));
        }

        if (options.OperationTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentException("The operation timeout must be positive.", nameof(options));
        }

        if (options.MaxErrorRetry < 0)
        {
            throw new ArgumentException("The retry count must not be negative.", nameof(options));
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
            ? new CryptographicException($"{Service} refused to unwrap the data key ({AwsErrors.SafeCode(ex)}).", ex)
            : new StorageUnavailableException(AwsErrors.Describe(Service, operation, ex), ex);
    }

    private async Task<T> CallAsync<T>(
        string operation, Func<CancellationToken, Task<T>> call, Func<string, AmazonServiceException, Exception> map, CancellationToken cancellationToken)
    {
        try
        {
            return await AwsErrors.WithDeadlineAsync(Service, operation, options.OperationTimeout, call, cancellationToken).ConfigureAwait(false);
        }
        catch (AmazonServiceException ex)
        {
            throw map(operation, ex);
        }
        catch (Exception ex) when (AwsErrors.IsTransport(ex))
        {
            throw new StorageUnavailableException($"{Service} could not be reached for {operation}.", ex);
        }
    }
}
