using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Azure;

/// <summary>
/// An <see cref="IKeyProtector"/> that wraps DEKs with an Azure Key Vault key (RSA-OAEP-256 or A256KW).
/// </summary>
/// <remarks>
/// <para><b>Context binding:</b> neither RSA-OAEP nor AES key wrap accepts additional data, so the protector binds the
/// <see cref="ProtectionContext"/> itself. The wrapped plaintext is
/// <c>SHA-256("kg-azure/1" || length-prefixed UTF-8 context pairs)[0..16] || DEK</c>. Unwrapping recomputes the
/// 16-byte prefix and compares it in constant time; a mismatch throws <see cref="CryptographicException"/>.</para>
/// <para><b>Versions:</b> the versioned key identifier returned by the service is recorded in every
/// <see cref="WrappedKey"/>, and unwrapping uses exactly that version, so KEK rotation never breaks old records.
/// A wrapped key must name a version of the configured key in the configured vault; anything else is refused, so a
/// tampered record cannot direct the gateway's credential at another vault or key.</para>
/// <para><b>Local wrap:</b> for RSA keys the SDK fetches the public key once and wraps locally; unwrap always runs in
/// the vault, where every call is audited. A local wrap succeeds even when the key is disabled or deleted, which would
/// create material that cannot be read until the key is usable again. So when <see cref="CheckHealthAsync"/> finds the
/// key unusable (disabled, deleted, expired, not yet valid, without wrapKey or unwrapKey, or of the wrong type), wraps
/// are refused with <see cref="CryptographicException"/> until a later health check finds it usable. Access denied,
/// purge protection off and outages do not refuse wraps: they do not show that the key is unusable.</para>
/// <para><b>Rotation:</b> with a versionless key identifier, <see cref="CheckHealthAsync"/> compares the key's current
/// version with the version the last wrap used; when the key has been rotated, it replaces the wrap client, so new
/// wraps use the new version from the next health check on (the server runs it on a fixed interval).</para>
/// </remarks>
public sealed class AzureKeyVaultKeyProtector : IKeyProtector, IBackendHealthCheck
{
    /// <summary>The provider name recorded in wrapped keys.</summary>
    public const string ProviderName = "azure-key-vault";

    /// <summary>
    /// The largest DEK accepted, in bytes. RSA-OAEP-256 with a 2048-bit key carries at most 190 bytes, of which the
    /// context binding uses 16; 128 leaves headroom and is far above the 32-byte DEKs the gateway uses.
    /// </summary>
    public const int MaxDekLength = 128;

    private const int BindingLength = 16;
    private const int MaxCachedUnwrapClients = 64;
    private static readonly byte[] BindingLabel = "kg-azure/1"u8.ToArray();

    private readonly bool followsCurrentVersion;
    private readonly KeyClient keyClient;
    private readonly Func<Uri, CryptographyClient> unwrapClientFactory;
    private readonly ConcurrentDictionary<string, CryptographyClient> unwrapClients = new(StringComparer.Ordinal);
    private readonly KeyVaultKeyIdentifier keyIdentifier;
    private readonly string algorithmName;
    private readonly KeyWrapAlgorithm algorithm;
    private readonly TimeSpan timeout;
    private readonly TimeProvider timeProvider;
    private readonly string component;
    private CryptographyClient wrapClient;
    private string? wrapVersion;
    private string? wrapRefusal;

    /// <summary>Initializes a new instance of the <see cref="AzureKeyVaultKeyProtector"/> class.</summary>
    /// <param name="options">The options.</param>
    /// <param name="credential">The Azure credential (see <see cref="AzureCredentialFactory"/>).</param>
    public AzureKeyVaultKeyProtector(AzureKeyVaultKeyProtectorOptions options, TokenCredential credential)
        : this(
            options ?? throw new ArgumentNullException(nameof(options)),
            new CryptographyClient(ValidatedKeyId(options, credential), credential, CryptoOptions(options)),
            new KeyClient(Identifier(options.KeyId).VaultUri, credential, KeyOptions(options)),
            uri => new CryptographyClient(uri, credential, CryptoOptions(options)))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AzureKeyVaultKeyProtector"/> class over existing clients (for tests or custom pipelines).</summary>
    /// <param name="options">The options. <see cref="AzureKeyVaultKeyProtectorOptions.MaxRetries"/> is not applied to existing clients.</param>
    /// <param name="wrapClient">The cryptography client for <see cref="AzureKeyVaultKeyProtectorOptions.KeyId"/>, used for wrapping.</param>
    /// <param name="keyClient">The key client for the key's vault, used for health checks.</param>
    /// <param name="unwrapClientFactory">Creates a cryptography client for a key identifier: a versioned one, for unwrapping, or the configured versionless one, to replace the wrap client after the key is rotated.</param>
    /// <param name="timeProvider">The clock used for key validity checks; defaults to the system clock.</param>
    public AzureKeyVaultKeyProtector(
        AzureKeyVaultKeyProtectorOptions options,
        CryptographyClient wrapClient,
        KeyClient keyClient,
        Func<Uri, CryptographyClient> unwrapClientFactory,
        TimeProvider? timeProvider = null)
    {
        Validate(options);
        ArgumentNullException.ThrowIfNull(wrapClient);
        ArgumentNullException.ThrowIfNull(keyClient);
        ArgumentNullException.ThrowIfNull(unwrapClientFactory);
        this.wrapClient = wrapClient;
        this.keyClient = keyClient;
        this.unwrapClientFactory = unwrapClientFactory;
        keyIdentifier = Identifier(options.KeyId);
        followsCurrentVersion = string.IsNullOrEmpty(keyIdentifier.Version);
        algorithmName = options.Algorithm;
        algorithm = ParseAlgorithm(options.Algorithm)!.Value;
        timeout = options.OperationTimeout;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        component = $"azure-key-vault:{keyIdentifier.VaultUri.Host}/keys/{keyIdentifier.Name}";
        bool isRsa = string.Equals(options.Algorithm, AzureKeyVaultKeyProtectorOptions.RsaOaep256, StringComparison.Ordinal);
        Capabilities = new ProtectorCapabilities(ProviderName, MaxDekLength, WrapsLocally: isRsa, BindsContext: true, IsProductionGrade: true);
    }

    /// <inheritdoc/>
    public ProtectorCapabilities Capabilities { get; }

    /// <inheritdoc/>
    /// <exception cref="ArgumentException">The DEK is empty, too long, or (for A256KW) not a multiple of 8 bytes.</exception>
    /// <exception cref="CryptographicException">Key Vault refused the operation, or the last health check found the key unusable (for example, disabled or deleted).</exception>
    /// <exception cref="StorageUnavailableException">Key Vault is unavailable, throttling, or timed out.</exception>
    public async Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (dek.Length is 0 or > MaxDekLength)
        {
            throw new ArgumentException($"The DEK must be 1 to {MaxDekLength} bytes.", nameof(dek));
        }

        if (algorithm == KeyWrapAlgorithm.A256KW && dek.Length % 8 != 0)
        {
            throw new ArgumentException("A256KW requires a DEK whose length is a multiple of 8 bytes.", nameof(dek));
        }

        if (Volatile.Read(ref wrapRefusal) is { } refusal)
        {
            throw new CryptographicException(
                $"Wrapping is refused because the last health check found the key-encryption key unusable: {refusal} "
                + "Wrapping resumes after a health check finds the key usable again.");
        }

        byte[] data = new byte[BindingLength + dek.Length];
        try
        {
            ComputeBinding(context, data.AsSpan(0, BindingLength));
            dek.Span.CopyTo(data.AsSpan(BindingLength));
            CryptographyClient client = Volatile.Read(ref wrapClient);
            WrapResult result = await RunAsync(token => client.WrapKeyAsync(algorithm, data, token), "wrap", cancellationToken).ConfigureAwait(false);
            if (result.EncryptedKey is not { Length: > 0 } || TryParseVersionedKeyId(result.KeyId) is not { } versioned)
            {
                throw new CryptographicException("Azure Key Vault returned an incomplete wrap result (no ciphertext or no versioned key identifier).");
            }

            Volatile.Write(ref wrapVersion, new KeyVaultKeyIdentifier(versioned).Version);

            return new WrappedKey(ProviderName, result.KeyId, algorithmName, result.EncryptedKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="CryptographicException">The wrapped key is not from this protector, Key Vault refused to unwrap it, or the context does not match.</exception>
    /// <exception cref="StorageUnavailableException">Key Vault is unavailable, throttling, or timed out.</exception>
    public async Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);
        if (!string.Equals(wrapped.ProviderName, ProviderName, StringComparison.Ordinal))
        {
            throw new CryptographicException("The wrapped key was not produced by the Azure Key Vault protector.");
        }

        KeyWrapAlgorithm wrapAlgorithm = ParseAlgorithm(wrapped.Algorithm)
            ?? throw new CryptographicException("The wrapped key uses an unsupported algorithm.");
        Uri versionedKeyId = TryParseVersionedKeyId(wrapped.KeyId)
            ?? throw new CryptographicException("The wrapped key does not reference a version of the configured key-encryption key.");
        if (wrapped.Ciphertext.IsEmpty)
        {
            throw new CryptographicException("The wrapped key is empty.");
        }

        CryptographyClient client = GetUnwrapClient(versionedKeyId);
        byte[] ciphertext = wrapped.Ciphertext.ToArray();
        UnwrapResult result = await RunAsync(token => client.UnwrapKeyAsync(wrapAlgorithm, ciphertext, token), "unwrap", cancellationToken).ConfigureAwait(false);
        byte[]? plaintext = result.Key;
        byte[] expected = new byte[BindingLength];
        try
        {
            if (plaintext is null || plaintext.Length <= BindingLength)
            {
                throw new CryptographicException("The unwrapped key has an invalid length.");
            }

            ComputeBinding(context, expected);
            if (!CryptographicOperations.FixedTimeEquals(plaintext.AsSpan(0, BindingLength), expected))
            {
                throw new CryptographicException("The wrapped key is not bound to this protection context.");
            }

            return KeyMaterial.Create(plaintext.Length - BindingLength, destination => plaintext.AsSpan(BindingLength).CopyTo(destination));
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            CryptographicOperations.ZeroMemory(expected);
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// KEK safety: reports <see cref="BackendHealthStatus.Unsafe"/> if the key is disabled, expired or
    /// not yet valid, does not permit wrapKey and unwrapKey, does not match the algorithm, or if its vault allows
    /// purging (recovery level containing "Purgeable", that is, purge protection off). Access denied or a missing key
    /// is also Unsafe; throttling, timeouts and network failures are <see cref="BackendHealthStatus.Degraded"/>.
    /// </remarks>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        (KeyVaultKey? Key, int? Status) outcome;
        try
        {
            outcome = await AzureErrors.RunAsync(
                async token =>
                {
                    try
                    {
                        KeyVaultKey key = (await keyClient.GetKeyAsync(keyIdentifier.Name, keyIdentifier.Version, token).ConfigureAwait(false)).Value;
                        return ((KeyVaultKey?)key, (int?)null);
                    }
                    catch (RequestFailedException ex) when (ex.Status is 401 or 403 or 404)
                    {
                        return (null, ex.Status);
                    }
                },
                timeout,
                "health",
                cancellationToken).ConfigureAwait(false);
        }
        catch (StorageUnavailableException ex)
        {
            return new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]);
        }
        catch (InvalidOperationException ex)
        {
            return new BackendHealth(BackendHealthStatus.Unsafe, component, [ex.Message]);
        }

        if (outcome.Key is not { } kek)
        {
            if (outcome.Status == 404)
            {
                const string missing = "The key-encryption key was not found (it may be deleted).";
                Volatile.Write(ref wrapRefusal, missing);
                return new BackendHealth(BackendHealthStatus.Unsafe, component, [missing]);
            }

            // Denied access says nothing about the key itself (the identity may only lack read access), so wraps go on.
            return new BackendHealth(
                BackendHealthStatus.Unsafe,
                component,
                [$"Azure Key Vault denied access to the key-encryption key (status {outcome.Status}). Check the gateway identity's permissions."]);
        }

        List<string> problems = Inspect(kek, out string? unusable);
        Volatile.Write(ref wrapRefusal, unusable);
        FollowRotation(kek.Properties.Version);
        return new BackendHealth(problems.Count == 0 ? BackendHealthStatus.Healthy : BackendHealthStatus.Unsafe, component, problems);
    }

    internal static void Validate(AzureKeyVaultKeyProtectorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _ = Identifier(options.KeyId);
        if (ParseAlgorithm(options.Algorithm) is null)
        {
            throw new ArgumentException(
                $"The algorithm must be {AzureKeyVaultKeyProtectorOptions.RsaOaep256} or {AzureKeyVaultKeyProtectorOptions.A256KW}.", nameof(options));
        }

        if (options.OperationTimeout <= TimeSpan.Zero || options.OperationTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentException("The operation timeout must be positive and at most 5 minutes.", nameof(options));
        }

        if (options.MaxRetries is < 0 or > 10)
        {
            throw new ArgumentException("MaxRetries must be between 0 and 10.", nameof(options));
        }
    }

    /// <summary>Computes the 16-byte context binding.</summary>
    /// <param name="context">The context.</param>
    /// <param name="destination">Receives 16 bytes.</param>
    internal static void ComputeBinding(ProtectionContext context, Span<byte> destination)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(BindingLabel);
        foreach (KeyValuePair<string, string> pair in context.ToPairs())
        {
            AppendField(hash, pair.Key);
            AppendField(hash, pair.Value);
        }

        Span<byte> digest = stackalloc byte[32];
        _ = hash.GetHashAndReset(digest);
        digest[..BindingLength].CopyTo(destination);
        CryptographicOperations.ZeroMemory(digest);
    }

    private static void AppendField(IncrementalHash hash, string value)
    {
        // Length-prefixed fields: no separator inside a value can make two different contexts hash the same input.
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }

    private static KeyWrapAlgorithm? ParseAlgorithm(string? name) => name switch
    {
        AzureKeyVaultKeyProtectorOptions.RsaOaep256 => KeyWrapAlgorithm.RsaOaep256,
        AzureKeyVaultKeyProtectorOptions.A256KW => KeyWrapAlgorithm.A256KW,
        _ => default(KeyWrapAlgorithm?),
    };

    private static KeyVaultKeyIdentifier Identifier(Uri? keyId)
    {
        if (keyId is null || !IsKeyUri(keyId) || !KeyVaultKeyIdentifier.TryCreate(keyId, out KeyVaultKeyIdentifier identifier))
        {
            throw new ArgumentException("The key identifier must be an https Key Vault key URI such as https://<vault>.vault.azure.net/keys/<name>[/<version>].", nameof(keyId));
        }

        return identifier;
    }

    /// <summary>Checks for an absolute https URI in the "keys" collection (the SDK parser accepts any collection).</summary>
    private static bool IsKeyUri(Uri uri)
        => uri.IsAbsoluteUri && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            && uri.AbsolutePath.StartsWith("/keys/", StringComparison.OrdinalIgnoreCase);

    private static Uri ValidatedKeyId(AzureKeyVaultKeyProtectorOptions options, TokenCredential credential)
    {
        Validate(options);
        ArgumentNullException.ThrowIfNull(credential);
        return options.KeyId;
    }

    private static CryptographyClientOptions CryptoOptions(AzureKeyVaultKeyProtectorOptions options)
    {
        CryptographyClientOptions clientOptions = new();
        Configure(clientOptions.Retry, options.MaxRetries);
        return clientOptions;
    }

    private static KeyClientOptions KeyOptions(AzureKeyVaultKeyProtectorOptions options)
    {
        KeyClientOptions clientOptions = new();
        Configure(clientOptions.Retry, options.MaxRetries);
        return clientOptions;
    }

    private static void Configure(RetryOptions retry, int maxRetries)
    {
        retry.Mode = RetryMode.Exponential;
        retry.MaxRetries = maxRetries;
        retry.Delay = TimeSpan.FromMilliseconds(500);
        retry.MaxDelay = TimeSpan.FromSeconds(2);
        retry.NetworkTimeout = TimeSpan.FromSeconds(3);
    }

    /// <summary>Lists the key's problems; <paramref name="unusable"/> receives the ones that make it unusable for wrapping and unwrapping (null if none).</summary>
    private List<string> Inspect(KeyVaultKey kek, out string? unusable)
    {
        List<string> problems = new();
        DateTimeOffset now = timeProvider.GetUtcNow();
        KeyProperties properties = kek.Properties;
        if (properties.Enabled != true)
        {
            problems.Add("The key-encryption key is disabled.");
        }

        if (properties.ExpiresOn is { } expires && expires <= now)
        {
            problems.Add("The key-encryption key has expired.");
        }

        if (properties.NotBefore is { } notBefore && notBefore > now)
        {
            problems.Add("The key-encryption key is not yet valid.");
        }

        if (!kek.KeyOperations.Contains(KeyOperation.WrapKey) || !kek.KeyOperations.Contains(KeyOperation.UnwrapKey))
        {
            problems.Add("The key-encryption key does not permit both wrapKey and unwrapKey.");
        }

        bool isRsaAlgorithm = algorithm == KeyWrapAlgorithm.RsaOaep256;
        bool typeMatches = isRsaAlgorithm
            ? kek.KeyType == KeyType.Rsa || kek.KeyType == KeyType.RsaHsm
            : kek.KeyType == KeyType.Oct || kek.KeyType == KeyType.OctHsm;
        if (!typeMatches)
        {
            problems.Add($"The key type does not match the configured algorithm {algorithmName}.");
        }

        // Everything above makes the key unusable; the purge protection check below does not.
        unusable = problems.Count == 0 ? null : string.Join(" ", problems);

        string? recoveryLevel = properties.RecoveryLevel;
        if (string.IsNullOrEmpty(recoveryLevel))
        {
            problems.Add("The vault did not report a recovery level, so purge protection cannot be verified.");
        }
        else if (recoveryLevel.Contains("Purgeable", StringComparison.OrdinalIgnoreCase))
        {
            problems.Add($"Purge protection is not enabled on the key-encryption key's vault (recovery level {recoveryLevel}); the KEK could be permanently destroyed.");
        }

        return problems;
    }

    private Uri? TryParseVersionedKeyId(string? keyId)
    {
        if (!Uri.TryCreate(keyId, UriKind.Absolute, out Uri? uri)
            || !IsKeyUri(uri)
            || !KeyVaultKeyIdentifier.TryCreate(uri, out KeyVaultKeyIdentifier identifier)
            || string.IsNullOrEmpty(identifier.Version)
            || !string.Equals(identifier.Name, keyIdentifier.Name, StringComparison.OrdinalIgnoreCase)
            || Uri.Compare(identifier.VaultUri, keyIdentifier.VaultUri, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) != 0)
        {
            return null;
        }

        return uri;
    }

    /// <summary>
    /// Replaces the wrap client when the key has a newer current version than the one the last wrap used. The SDK
    /// caches the public key of the version it fetched first, so without this, local RSA wraps would keep using the old
    /// version until restart.
    /// </summary>
    private void FollowRotation(string? currentVersion)
    {
        string? used = Volatile.Read(ref wrapVersion);
        if (!followsCurrentVersion || string.IsNullOrEmpty(currentVersion) || used is null
            || string.Equals(used, currentVersion, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        Volatile.Write(ref wrapClient, unwrapClientFactory(new Uri(keyIdentifier.VaultUri, "keys/" + keyIdentifier.Name)));
        Volatile.Write(ref wrapVersion, null);
    }

    private CryptographyClient GetUnwrapClient(Uri versionedKeyId)
    {
        if (unwrapClients.Count >= MaxCachedUnwrapClients)
        {
            unwrapClients.Clear();
        }

        return unwrapClients.GetOrAdd(versionedKeyId.AbsoluteUri, _ => unwrapClientFactory(versionedKeyId));
    }

    private Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> call, string operation, CancellationToken cancellationToken)
        => AzureErrors.RunAsync(
            async token =>
            {
                try
                {
                    return await call(token).ConfigureAwait(false);
                }
#pragma warning disable MA0054 // The SDK exceptions embed raw responses; only the status is kept (see AzureErrors).
                catch (RequestFailedException ex) when (ex.Status is 400 or 403 or 404 or 409)
                {
                    throw new CryptographicException(
                        $"Azure Key Vault refused to {operation} with the key-encryption key (status {ex.Status}{AzureErrors.Code(ex)}). "
                        + "The key may be disabled, deleted or not permitted for this identity, or the wrapped key is invalid.");
                }
                catch (InvalidOperationException) when (string.Equals(operation, "wrap", StringComparison.Ordinal))
                {
                    // The SDK's local RSA provider throws this when the key is outside its nbf/exp validity period.
                    throw new CryptographicException("The key-encryption key is not currently valid for wrapping (check its activation and expiry dates).");
                }
#pragma warning restore MA0054
            },
            timeout,
            operation,
            cancellationToken);
}
