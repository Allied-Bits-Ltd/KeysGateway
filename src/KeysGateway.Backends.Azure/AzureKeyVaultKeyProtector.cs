using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

using KeysGateway.Backends.Azure.Translations;
using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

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
/// tampered record cannot direct the gateway's credential at another vault or key. The identifier used for the call
/// is rebuilt from the configured vault and key name and the record's version, which must be 32 hexadecimal digits;
/// a record with any other form (a query, extra path segments, another port) is refused.</para>
/// <para><b>Pinning:</b> a versioned <see cref="AzureKeyVaultKeyProtectorOptions.KeyId"/> pins the key version: every
/// wrap and every health check uses that version, and a wrap result naming another version is refused. This is the
/// recommended form: with a versionless identifier, anyone who can create or import a version of the key (without
/// being able to unwrap) decides the key that new DEKs are wrapped under.</para>
/// <para><b>Local wrap:</b> for RSA keys the SDK fetches the public key once and wraps locally; unwrap always runs in
/// the vault, where every call is audited. A local wrap succeeds even when the key is disabled or deleted, which would
/// create material that cannot be read until the key is usable again. So when <see cref="CheckHealthAsync"/> finds the
/// key unusable (disabled, deleted, expired, not yet valid, without wrapKey or unwrapKey, or of the wrong type), wraps
/// are refused with <see cref="CryptographicException"/> until a later health check finds it usable. Access denied,
/// purge protection off and outages do not refuse wraps: they do not show that the key is unusable.</para>
/// <para><b>Rotation:</b> with a versionless key identifier, <see cref="CheckHealthAsync"/> compares the key's current
/// version with the version the last wrap used; when the key has been rotated, it replaces the wrap client, so new
/// wraps use the new version from the next health check on (the server runs it on a fixed interval). Every change of
/// the current version seen by a health check is logged as a warning (event 8160) with the old and new versions, so
/// that an unexpected new version can be investigated.</para>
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
    private const int VersionLength = 32;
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
    private readonly string keyUri;
    private readonly ILogger logger;
    private CryptographyClient wrapClient;
    private string? wrapVersion;
    private string? wrapRefusal;
    private string? observedVersion;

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
        keyUri = options.KeyId.AbsoluteUri;
        logger = options.Logger;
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
            throw new ArgumentException(AzureMessages.KeyDekLength.Filled(MaxDekLength), nameof(dek));
        }

        if (algorithm == KeyWrapAlgorithm.A256KW && dek.Length % 8 != 0)
        {
            throw new ArgumentException(AzureMessages.KeyDekNotMultipleOf8.Filled(AzureKeyVaultKeyProtectorOptions.A256KW), nameof(dek));
        }

        if (Volatile.Read(ref wrapRefusal) is { } refusal)
        {
            logger.LogAzureKeyWrapRefused(keyUri, refusal);
            throw new CryptographicException(AzureMessages.KeyWrapRefused.Filled(refusal));
        }

        byte[] data = new byte[BindingLength + dek.Length];
        try
        {
            ComputeBinding(context, data.AsSpan(0, BindingLength));
            dek.Span.CopyTo(data.AsSpan(BindingLength));
            CryptographyClient client = Volatile.Read(ref wrapClient);
            WrapResult result = await RunAsync(
                token => AzureErrors.CallAsync(logger, "WrapKey", keyUri, () => client.WrapKeyAsync(algorithm, data, token), _ => 0),
                keyUri,
                "wrap",
                cancellationToken).ConfigureAwait(false);
            if (result.EncryptedKey is not { Length: > 0 } || TryParseVersion(result.KeyId) is not { } version)
            {
                throw new CryptographicException(AzureMessages.KeyIncompleteWrapResult.CurrentValue);
            }

            if (!followsCurrentVersion && !string.Equals(version, keyIdentifier.Version, StringComparison.OrdinalIgnoreCase))
            {
                // A pinned version must never be replaced, not even by what the service reports.
                logger.LogAzureKeyWrapOtherVersion(keyUri, version);
                throw new CryptographicException(AzureMessages.KeyWrapOtherVersion.CurrentValue);
            }

            Volatile.Write(ref wrapVersion, version);
            string recorded = VersionedKeyId(version).AbsoluteUri;
            logger.LogAzureKeyWrapped(dek.Length, recorded, algorithmName, result.EncryptedKey.Length);

            return new WrappedKey(ProviderName, recorded, algorithmName, result.EncryptedKey);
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
            LogUnwrapRejected("other-provider", wrapped);
            throw new CryptographicException(AzureMessages.KeyWrappedKeyFromOtherProvider.CurrentValue);
        }

        if (ParseAlgorithm(wrapped.Algorithm) is not { } wrapAlgorithm)
        {
            LogUnwrapRejected("unsupported-algorithm", wrapped);
            throw new CryptographicException(AzureMessages.KeyUnsupportedAlgorithm.CurrentValue);
        }

        if (TryParseVersion(wrapped.KeyId) is not { } version)
        {
            LogUnwrapRejected("other-key", wrapped);
            throw new CryptographicException(AzureMessages.KeyWrappedKeyOtherKey.CurrentValue);
        }

        if (wrapped.Ciphertext.IsEmpty)
        {
            LogUnwrapRejected("empty-ciphertext", wrapped);
            throw new CryptographicException(AzureMessages.KeyWrappedKeyEmpty.CurrentValue);
        }

        // Rebuilt from the configured vault and key name: nothing but the validated version comes from the record.
        Uri versionedKeyId = VersionedKeyId(version);
        CryptographyClient client = GetUnwrapClient(versionedKeyId);
        byte[] ciphertext = wrapped.Ciphertext.ToArray();
        string target = versionedKeyId.AbsoluteUri;
        UnwrapResult result = await RunAsync(
            token => AzureErrors.CallAsync(logger, "UnwrapKey", target, () => client.UnwrapKeyAsync(wrapAlgorithm, ciphertext, token), _ => 0),
            target,
            "unwrap",
            cancellationToken).ConfigureAwait(false);
        byte[]? plaintext = result.Key;
        byte[] expected = new byte[BindingLength];
        try
        {
            if (plaintext is null || plaintext.Length <= BindingLength)
            {
                logger.LogAzureKeyUnwrapCheckFailed(target, "invalid-length");
                throw new CryptographicException(AzureMessages.KeyUnwrappedInvalidLength.CurrentValue);
            }

            ComputeBinding(context, expected);
            if (!CryptographicOperations.FixedTimeEquals(plaintext.AsSpan(0, BindingLength), expected))
            {
                logger.LogAzureKeyUnwrapCheckFailed(target, "context-mismatch");
                throw new CryptographicException(AzureMessages.KeyContextMismatch.CurrentValue);
            }

            logger.LogAzureKeyUnwrapped(plaintext.Length - BindingLength, target, wrapped.Algorithm);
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
        long start = Stopwatch.GetTimestamp();
        try
        {
            outcome = await AzureErrors.RunAsync(
                logger,
                keyUri,
                async token =>
                {
                    try
                    {
                        KeyVaultKey key = (await AzureErrors.CallAsync(
                            logger,
                            "GetKey",
                            keyUri,
                            () => keyClient.GetKeyAsync(keyIdentifier.Name, keyIdentifier.Version, token),
                            r => AzureErrors.StatusOf(r.GetRawResponse())).ConfigureAwait(false)).Value;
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
            logger.LogAzureKeyHealthFailed(keyUri, nameof(BackendHealthStatus.Degraded), "unavailable", AzureErrors.ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]);
        }
        catch (InvalidOperationException ex)
        {
            logger.LogAzureKeyHealthFailed(keyUri, nameof(BackendHealthStatus.Unsafe), "rejected", AzureErrors.ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Unsafe, component, [ex.Message]);
        }

        if (outcome.Key is not { } kek)
        {
            if (outcome.Status == 404)
            {
                string missing = AzureMessages.KeyNotFound.CurrentValue;
                Volatile.Write(ref wrapRefusal, missing);
                logger.LogAzureKeyHealthFailed(keyUri, nameof(BackendHealthStatus.Unsafe), "not-found", AzureErrors.ElapsedMs(start));
                return new BackendHealth(BackendHealthStatus.Unsafe, component, [missing]);
            }

            // Denied access says nothing about the key itself (the identity may only lack read access), so wraps go on.
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAzureKeyHealthFailed(
                    keyUri,
                    nameof(BackendHealthStatus.Unsafe),
                    "access-denied-" + outcome.Status.GetValueOrDefault().ToString(CultureInfo.InvariantCulture),
                    AzureErrors.ElapsedMs(start));
            }

            return new BackendHealth(
                BackendHealthStatus.Unsafe,
                component,
                [AzureMessages.KeyAccessDenied.Filled(outcome.Status.GetValueOrDefault())]);
        }

        List<string> problems = Inspect(kek, out string? unusable);
        string? previousRefusal = Interlocked.Exchange(ref wrapRefusal, unusable);
        if (previousRefusal is not null && unusable is null)
        {
            logger.LogAzureKeyWrapsResumed(keyUri);
        }

        ObserveVersion(kek.Properties.Version);
        FollowRotation(kek.Properties.Version);
        BackendHealthStatus status = problems.Count == 0 ? BackendHealthStatus.Healthy : BackendHealthStatus.Unsafe;
        if (logger.IsEnabled(LogLevel.Debug))
        {
            KeyProperties properties = kek.Properties;
            logger.LogAzureKeyHealth(
                keyUri,
                status.ToString(),
                properties.Version ?? string.Empty,
                kek.KeyType.ToString(),
                properties.Enabled?.ToString() ?? string.Empty,
                properties.RecoveryLevel ?? string.Empty,
                problems.Count,
                unusable is not null,
                AzureErrors.ElapsedMs(start));
        }

        return new BackendHealth(status, component, problems);
    }

    internal static void Validate(AzureKeyVaultKeyProtectorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _ = Identifier(options.KeyId);
        if (ParseAlgorithm(options.Algorithm) is null)
        {
            throw new ArgumentException(
                AzureMessages.KeyAlgorithmInvalid.Filled(AzureKeyVaultKeyProtectorOptions.RsaOaep256, AzureKeyVaultKeyProtectorOptions.A256KW), nameof(options));
        }

        if (options.OperationTimeout <= TimeSpan.Zero || options.OperationTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentException(AzureMessages.OperationTimeoutRange.CurrentValue, nameof(options));
        }

        if (options.MaxRetries is < 0 or > 10)
        {
            throw new ArgumentException(AzureMessages.MaxRetriesRange.Filled(nameof(AzureKeyVaultKeyProtectorOptions.MaxRetries)), nameof(options));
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
        if (keyId is null || !IsKeyUri(keyId) || !KeyVaultKeyIdentifier.TryCreate(keyId, out KeyVaultKeyIdentifier identifier)
            || (!string.IsNullOrEmpty(identifier.Version) && !IsVersion(identifier.Version)))
        {
            throw new ArgumentException(AzureMessages.KeyIdInvalid.CurrentValue, nameof(keyId));
        }

        return identifier;
    }

    /// <summary>
    /// Checks for an absolute https URI in the "keys" collection (the SDK parser accepts any collection), without user
    /// information, query or fragment, with the key name and at most a version as further path segments.
    /// </summary>
    private static bool IsKeyUri(Uri uri)
        => uri.IsAbsoluteUri && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0
            && uri.AbsolutePath.StartsWith("/keys/", StringComparison.OrdinalIgnoreCase)
            && uri.AbsolutePath.TrimEnd('/').Split('/').Length is 3 or 4;

    /// <summary>Checks the form of a key version: 32 hexadecimal digits, as Key Vault and Managed HSM issue them.</summary>
    private static bool IsVersion(string version)
        => version.Length == VersionLength && version.All(char.IsAsciiHexDigit);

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
            problems.Add(AzureMessages.KeyDisabled.CurrentValue);
        }

        if (properties.ExpiresOn is { } expires && expires <= now)
        {
            problems.Add(AzureMessages.KeyExpired.CurrentValue);
        }

        if (properties.NotBefore is { } notBefore && notBefore > now)
        {
            problems.Add(AzureMessages.KeyNotYetValid.CurrentValue);
        }

        if (!kek.KeyOperations.Contains(KeyOperation.WrapKey) || !kek.KeyOperations.Contains(KeyOperation.UnwrapKey))
        {
            problems.Add(AzureMessages.KeyOperationsMissing.CurrentValue);
        }

        bool isRsaAlgorithm = algorithm == KeyWrapAlgorithm.RsaOaep256;
        bool typeMatches = isRsaAlgorithm
            ? kek.KeyType == KeyType.Rsa || kek.KeyType == KeyType.RsaHsm
            : kek.KeyType == KeyType.Oct || kek.KeyType == KeyType.OctHsm;
        if (!typeMatches)
        {
            problems.Add(AzureMessages.KeyTypeMismatch.Filled(algorithmName));
        }

        // Everything above makes the key unusable; the purge protection check below does not.
        unusable = problems.Count == 0 ? null : string.Join(" ", problems);

        string? recoveryLevel = properties.RecoveryLevel;
        if (string.IsNullOrEmpty(recoveryLevel))
        {
            problems.Add(AzureMessages.KeyNoRecoveryLevel.CurrentValue);
        }
        else if (recoveryLevel.Contains("Purgeable", StringComparison.OrdinalIgnoreCase))
        {
            problems.Add(AzureMessages.KeyPurgeProtectionOff.Filled(recoveryLevel));
        }

        return problems;
    }

    /// <summary>
    /// Returns the version named by a versioned identifier of the configured key in the configured vault (same host
    /// and port), or null for anything else.
    /// </summary>
    private string? TryParseVersion(string? keyId)
    {
        if (!Uri.TryCreate(keyId, UriKind.Absolute, out Uri? uri)
            || !IsKeyUri(uri)
            || !KeyVaultKeyIdentifier.TryCreate(uri, out KeyVaultKeyIdentifier identifier)
            || identifier.Version is not { } version
            || !IsVersion(version)
            || !string.Equals(identifier.Name, keyIdentifier.Name, StringComparison.OrdinalIgnoreCase)
            || Uri.Compare(uri, keyIdentifier.VaultUri, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) != 0)
        {
            return null;
        }

        return version;
    }

    /// <summary>Builds the identifier of a version of the configured key from the configured vault and key name.</summary>
    private Uri VersionedKeyId(string version) => new(keyIdentifier.VaultUri, "keys/" + keyIdentifier.Name + "/" + version);

    /// <summary>
    /// Warns when the current version of a versionless key differs from the one the previous health check (or, before
    /// the first one, the last wrap) saw: someone created, imported or rotated a version, and new wraps will use it.
    /// </summary>
    private void ObserveVersion(string? currentVersion)
    {
        if (!followsCurrentVersion || string.IsNullOrEmpty(currentVersion))
        {
            return;
        }

        string? previous = Interlocked.Exchange(ref observedVersion, currentVersion) ?? Volatile.Read(ref wrapVersion);
        if (previous is not null && !string.Equals(previous, currentVersion, StringComparison.OrdinalIgnoreCase))
        {
            logger.LogAzureKeyVersionChanged(keyUri, previous, currentVersion);
        }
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

        logger.LogAzureKeyRotationFollowed(keyUri, used, currentVersion);
        Volatile.Write(ref wrapClient, unwrapClientFactory(new Uri(keyIdentifier.VaultUri, "keys/" + keyIdentifier.Name)));
        Volatile.Write(ref wrapVersion, null);
    }

    private CryptographyClient GetUnwrapClient(Uri versionedKeyId)
    {
        int cached = unwrapClients.Count;
        if (cached >= MaxCachedUnwrapClients)
        {
            unwrapClients.Clear();
            logger.LogAzureKeyUnwrapClientsCleared(cached);
        }

        return unwrapClients.GetOrAdd(versionedKeyId.AbsoluteUri, _ => unwrapClientFactory(versionedKeyId));
    }

    private void LogUnwrapRejected(string reason, WrappedKey wrapped)
        => logger.LogAzureKeyUnwrapRejected(reason, wrapped.ProviderName, wrapped.Algorithm, wrapped.KeyId, wrapped.Ciphertext.Length);

    private Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> call, string target, string operation, CancellationToken cancellationToken)
        => AzureErrors.RunAsync(
            logger,
            target,
            async token =>
            {
                try
                {
                    return await call(token).ConfigureAwait(false);
                }
#pragma warning disable MA0054 // The SDK exceptions embed raw responses; only the status is kept (see AzureErrors).
                catch (RequestFailedException ex) when (ex.Status is 400 or 403 or 404 or 409)
                {
                    string detail = AzureErrors.StatusDetail(ex);
                    logger.LogAzureKeyRefusedByVault(operation, target, detail);
                    throw new CryptographicException(AzureMessages.KeyOperationRefused.Filled(operation, detail));
                }
                catch (InvalidOperationException) when (string.Equals(operation, "wrap", StringComparison.Ordinal))
                {
                    // The SDK's local RSA provider throws this when the key is outside its nbf/exp validity period.
                    logger.LogAzureKeyRefusedByVault(operation, target, "not-valid-for-wrapping");
                    throw new CryptographicException(AzureMessages.KeyNotValidForWrapping.CurrentValue);
                }
#pragma warning restore MA0054
            },
            timeout,
            operation,
            cancellationToken);
}
