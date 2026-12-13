using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Private helpers are ordered by the flow they implement rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Core.Transit;

/// <content>Encrypt, decrypt, rewrap and datakey.</content>
public sealed partial class TransitService
{
    /// <summary>The maximum number of items in one encrypt, decrypt or rewrap request.</summary>
    internal const int MaxBatchItems = 1000;

    private const string OpEncrypt = "encrypt";
    private const string OpDecrypt = "decrypt";
    private const string OpRewrap = "rewrap";
    private const string OpDataKey = "datakey";
    private const string RequestedLatest = "latest";
    private const string RequestedCiphertext = "ciphertext";

    /// <summary>Encrypts each item with the key's latest version, or the version the item asks for.</summary>
    /// <param name="principal">The principal; needs <see cref="GatewayPermissions.Encrypt"/>.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="items">The items, at most 1,000; the caller owns and disposes their plaintext.</param>
    /// <param name="autoCreate">
    /// The settings to create a missing key with, or <see langword="null"/> to never create one. A key is created only if
    /// the principal also has <see cref="GatewayPermissions.Create"/>.
    /// </param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>One result per item, in order.</returns>
    public Task<IReadOnlyList<TransitItemResult>> EncryptAsync(
        GatewayPrincipal principal, TransitMount mount, string name, IReadOnlyList<TransitItem> items, TransitKeySettings? autoCreate, CancellationToken cancellationToken)
        => RunAsync(OpEncrypt, principal, mount, name, () => EncryptCoreAsync(principal, mount, name, items, autoCreate, cancellationToken));

    /// <summary>Decrypts each item.</summary>
    /// <param name="principal">The principal; needs <see cref="GatewayPermissions.Decrypt"/>.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="items">The items, at most 1,000.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>One result per item, in order; the caller disposes their plaintext.</returns>
    public Task<IReadOnlyList<TransitItemResult>> DecryptAsync(
        GatewayPrincipal principal, TransitMount mount, string name, IReadOnlyList<TransitItem> items, CancellationToken cancellationToken)
        => RunAsync(OpDecrypt, principal, mount, name, () => CryptCoreAsync(OpDecrypt, GatewayPermissions.Decrypt, principal, mount, name, items, cancellationToken));

    /// <summary>
    /// Decrypts each item and encrypts it again with the key's latest version, or the version the item asks for. The
    /// plaintext never leaves the gateway.
    /// </summary>
    /// <param name="principal">The principal; needs <see cref="GatewayPermissions.Encrypt"/> and <see cref="GatewayPermissions.Decrypt"/>.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="items">The items, at most 1,000.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>One result per item, in order.</returns>
    public Task<IReadOnlyList<TransitItemResult>> RewrapAsync(
        GatewayPrincipal principal, TransitMount mount, string name, IReadOnlyList<TransitItem> items, CancellationToken cancellationToken)
        => RunAsync(OpRewrap, principal, mount, name, () => CryptCoreAsync(
            OpRewrap, GatewayPermissions.Encrypt | GatewayPermissions.Decrypt, principal, mount, name, items, cancellationToken));

    /// <summary>Generates a random data key and returns it encrypted under the Transit key, and optionally in plaintext.</summary>
    /// <param name="principal">The principal; needs <see cref="GatewayPermissions.Encrypt"/>.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="bits">The data key length in bits: 128, 256 or 512 (0 means 256).</param>
    /// <param name="keyVersion">The key version to encrypt with, or <see langword="null"/> or 0 for the latest.</param>
    /// <param name="includePlaintext">Whether to return the data key itself (<c>datakey/plaintext</c>).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The data key; the caller disposes its plaintext.</returns>
    public Task<TransitDataKey> GenerateDataKeyAsync(
        GatewayPrincipal principal, TransitMount mount, string name, int bits, int? keyVersion, bool includePlaintext, CancellationToken cancellationToken)
        => RunAsync(OpDataKey, principal, mount, name, () => DataKeyCoreAsync(principal, mount, name, bits, keyVersion, includePlaintext, cancellationToken));

    private async Task<IReadOnlyList<TransitItemResult>> EncryptCoreAsync(
        GatewayPrincipal principal, TransitMount mount, string name, IReadOnlyList<TransitItem> items, TransitKeySettings? autoCreate, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(items);
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Encrypt, OpEncrypt, ct).ConfigureAwait(false);
        CheckBatch(ctx, OpEncrypt, items);
        TransitKeyDocument document = await LoadForEncryptAsync(ctx, principal, autoCreate, ct).ConfigureAwait(false);
        return await ProcessAsync(ctx, document, OpEncrypt, items, ct).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<TransitItemResult>> CryptCoreAsync(
        string operation, GatewayPermissions permission, GatewayPrincipal principal, TransitMount mount, string name, IReadOnlyList<TransitItem> items, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(items);
        Context ctx = await OpenAsync(principal, mount, name, permission, operation, ct).ConfigureAwait(false);
        CheckBatch(ctx, operation, items);
        (TransitKeyDocument? document, _, _) = await LoadLiveAsync(ctx, ct).ConfigureAwait(false);
        if (document is null)
        {
            throw KeyNotFound(ctx, operation);
        }

        return await ProcessAsync(ctx, document, operation, items, ct).ConfigureAwait(false);
    }

    private async Task<TransitDataKey> DataKeyCoreAsync(
        GatewayPrincipal principal, TransitMount mount, string name, int bits, int? keyVersion, bool includePlaintext, CancellationToken ct)
    {
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Encrypt, OpDataKey, ct).ConfigureAwait(false);
        int length = bits switch
        {
            0 or 256 => 32,
            128 => 16,
            512 => 64,
            _ => 0,
        };
        if (length == 0)
        {
            logger.LogTransitDataKeyBitsRefused(mount.Path, ctx.Name, bits);
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitDataKeyBitsInvalid.Filled(c, bits)));
        }

        (TransitKeyDocument? document, _, _) = await LoadLiveAsync(ctx, ct).ConfigureAwait(false);
        if (document is null)
        {
            throw KeyNotFound(ctx, OpDataKey);
        }

        using CryptoRequest request = new(ctx, document, OpDataKey, 1);
        TransitItemError error = EncryptionVersion(request, keyVersion, out int version, out TransitStoredVersion? stored);
        if (error != TransitItemError.None)
        {
            LogItemRefused(request, 0, error, version);
            throw error == TransitItemError.VersionBelowMinEncryption
                ? Invalid(new LocalizedMessage(c => CoreMessages.TransitEncryptionVersionBelowMin.Filled(c, version, document.MinEncryptionVersion)))
                : Invalid(new LocalizedMessage(c => CoreMessages.TransitVersionNotAvailable.Filled(c, version, document.LatestVersion)));
        }

        KeyMaterial key = await VersionKeyAsync(request, stored!, ct).ConfigureAwait(false);
        KeyMaterial dataKey = KeyMaterial.Generate(length);
        try
        {
            string ciphertext = Seal(key, version, dataKey.Span);
            logger.LogTransitDataKeyGenerated(mount.Path, ctx.Name, length, version, includePlaintext);
            if (includePlaintext)
            {
                return new TransitDataKey(ciphertext, dataKey, version);
            }

            dataKey.Dispose();
            return new TransitDataKey(ciphertext, null, version);
        }
        catch
        {
            dataKey.Dispose();
            throw;
        }
    }

    private void CheckBatch(Context ctx, string operation, IReadOnlyList<TransitItem> items)
    {
        if (items.Count > MaxBatchItems)
        {
            int count = items.Count;
            logger.LogTransitBatchTooLarge(operation, ctx.Mount.Path, ctx.Name, count, MaxBatchItems);
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitBatchTooLarge.Filled(c, count, MaxBatchItems)));
        }

        if (logger.IsEnabled(LogLevel.Trace))
        {
            long plaintext = items.Sum(i => (long)(i.Plaintext?.Length ?? 0));
            long ciphertext = items.Sum(i => (long)(i.Ciphertext?.Length ?? 0));
            long context = items.Sum(i => (long)i.ContextLength);
            logger.LogTransitRequestShape(
                operation, ctx.Mount.Path, ctx.Name, items.Count, plaintext, ciphertext, context, items.Count(i => i.KeyVersion is not null), items.Count(i => i.HasNonce));
        }
    }

    // Loads the key for encrypt, creating it first when it is missing, the request asks for that and the principal may.
    private async Task<TransitKeyDocument> LoadForEncryptAsync(Context ctx, GatewayPrincipal principal, TransitKeySettings? autoCreate, CancellationToken ct)
    {
        (TransitKeyDocument? document, _, _) = await LoadLiveAsync(ctx, ct).ConfigureAwait(false);
        if (document is not null)
        {
            return document;
        }

        if (autoCreate is null)
        {
            logger.LogTransitAutoCreateRefused(ctx.Mount.Path, ctx.Name, principal.Id, "not-requested");
            throw KeyNotFound(ctx, OpEncrypt);
        }

        if ((principal.Permissions & GatewayPermissions.Create) != GatewayPermissions.Create)
        {
            logger.LogTransitAutoCreateRefused(ctx.Mount.Path, ctx.Name, principal.Id, "permission-missing-create");
            throw KeyNotFound(ctx, OpEncrypt);
        }

        logger.LogTransitAutoCreate(ctx.Mount.Path, ctx.Name, principal.Id);
        await CreateCoreAsync(principal, ctx.Mount, ctx.Name, autoCreate, "auto-created", ct).ConfigureAwait(false);
        (document, _, _) = await LoadLiveAsync(ctx, ct).ConfigureAwait(false);
        return document ?? throw KeyNotFound(ctx, OpEncrypt);
    }

    // Runs every item against one key document. On an exception, plaintext already decrypted is zeroed.
    private async Task<IReadOnlyList<TransitItemResult>> ProcessAsync(
        Context ctx, TransitKeyDocument document, string operation, IReadOnlyList<TransitItem> items, CancellationToken ct)
    {
        using CryptoRequest request = new(ctx, document, operation, items.Count);
        TransitItemResult[] results = new TransitItemResult[items.Count];
        try
        {
            for (int i = 0; i < items.Count; i++)
            {
                TransitItem item = items[i] ?? new TransitItem();
                results[i] = operation switch
                {
                    OpEncrypt => await EncryptItemAsync(request, i, item, ct).ConfigureAwait(false),
                    OpDecrypt => await DecryptItemAsync(request, i, item, ct).ConfigureAwait(false),
                    _ => await RewrapItemAsync(request, i, item, ct).ConfigureAwait(false),
                };
            }
        }
        catch
        {
            foreach (TransitItemResult? result in results)
            {
                result?.Plaintext?.Dispose();
            }

            throw;
        }

        if (logger.IsEnabled(LogLevel.Debug))
        {
            string reasons = request.Failures.Count == 0
                ? "none"
                : string.Join(", ", request.Failures.Select(f => string.Create(CultureInfo.InvariantCulture, $"{f.Key}: {f.Value}")));
            logger.LogTransitBatchOutcome(
                operation, ctx.Mount.Path, ctx.Name, items.Count, request.Failures.Values.Sum(), reasons, Math.Round(Stopwatch.GetElapsedTime(request.Start).TotalMilliseconds, 2));
        }

        return results;
    }

    private async Task<TransitItemResult> EncryptItemAsync(CryptoRequest request, int index, TransitItem item, CancellationToken ct)
    {
        if (item.HasNonce)
        {
            return Refuse(request, index, item, TransitItemError.NonceNotSupported, 0);
        }

        if (item.Plaintext is null)
        {
            return Refuse(request, index, item, TransitItemError.PlaintextMissing, 0);
        }

        TransitItemError error = EncryptionVersion(request, item.KeyVersion, out int version, out TransitStoredVersion? stored);
        if (error != TransitItemError.None)
        {
            return Refuse(request, index, item, error, version);
        }

        KeyMaterial key = await VersionKeyAsync(request, stored!, ct).ConfigureAwait(false);
        return Succeed(request, index, new TransitItemResult(Seal(key, version, item.Plaintext.Span), null, version, item.Reference, TransitItemError.None));
    }

    private async Task<TransitItemResult> DecryptItemAsync(CryptoRequest request, int index, TransitItem item, CancellationToken ct)
    {
        (KeyMaterial? plaintext, int version, TransitItemError error) = await OpenItemAsync(request, item, ct).ConfigureAwait(false);
        return plaintext is null
            ? Refuse(request, index, item, error, version)
            : Succeed(request, index, new TransitItemResult(null, plaintext, version, item.Reference, TransitItemError.None));
    }

    private async Task<TransitItemResult> RewrapItemAsync(CryptoRequest request, int index, TransitItem item, CancellationToken ct)
    {
        (KeyMaterial? plaintext, int oldVersion, TransitItemError error) = await OpenItemAsync(request, item, ct).ConfigureAwait(false);
        if (plaintext is null)
        {
            return Refuse(request, index, item, error, oldVersion);
        }

        using (plaintext)
        {
            error = EncryptionVersion(request, item.KeyVersion, out int version, out TransitStoredVersion? stored);
            if (error != TransitItemError.None)
            {
                return Refuse(request, index, item, error, version);
            }

            KeyMaterial key = await VersionKeyAsync(request, stored!, ct).ConfigureAwait(false);
            return Succeed(request, index, new TransitItemResult(Seal(key, version, plaintext.Span), null, version, item.Reference, TransitItemError.None));
        }
    }

    // Reads and decrypts an item's ciphertext; returns the plaintext, or null with the reason.
    private async Task<(KeyMaterial? Plaintext, int Version, TransitItemError Error)> OpenItemAsync(CryptoRequest request, TransitItem item, CancellationToken ct)
    {
        if (item.Ciphertext is null)
        {
            return (null, 0, TransitItemError.CiphertextMissing);
        }

        if (!TransitCiphertext.TryParse(item.Ciphertext, out int version, out byte[] payload, out TransitCiphertextError parseError))
        {
            return (null, 0, parseError switch
            {
                TransitCiphertextError.NoPrefix => TransitItemError.BadCiphertextPrefix,
                TransitCiphertextError.BadVersion => TransitItemError.BadCiphertextVersion,
                TransitCiphertextError.BadBase64 => TransitItemError.BadCiphertextBase64,
                _ => TransitItemError.CiphertextTooShort,
            });
        }

        TransitKeyDocument document = request.KeyDocument;
        if (version < document.MinDecryptionVersion)
        {
            return (null, version, TransitItemError.VersionTooOld);
        }

        if (version > document.LatestVersion)
        {
            return (null, version, TransitItemError.VersionTooNew);
        }

        TransitStoredVersion? stored = request.Stored(version);
        if (stored is null || stored.Destroyed || version < document.MinAvailableVersion)
        {
            return (null, version, TransitItemError.VersionDestroyed);
        }

        NoteVersion(request, version, RequestedCiphertext);
        KeyMaterial key = await VersionKeyAsync(request, stored, ct).ConfigureAwait(false);
        KeyMaterial? plaintext = TransitCipher.Decrypt(key.Span[..TransitCipher.KeySize], payload);
        return plaintext is null ? (null, version, TransitItemError.DecryptionFailed) : (plaintext, version, TransitItemError.None);
    }

    // The encryption version rules: the requested version (null or 0 means the latest), not above the latest and not
    // below a non-zero minimum encryption version or the minimum decryption version. The minimum encryption version is
    // never the default.
    private TransitItemError EncryptionVersion(CryptoRequest request, int? requested, out int version, out TransitStoredVersion? stored)
    {
        TransitKeyDocument document = request.KeyDocument;
        version = requested is null or 0 ? document.LatestVersion : requested.Value;
        stored = null;
        if (version > document.LatestVersion)
        {
            return TransitItemError.VersionTooNew;
        }

        if (version < 1 || (document.MinEncryptionVersion > 0 && version < document.MinEncryptionVersion))
        {
            return TransitItemError.VersionBelowMinEncryption;
        }

        // A version below the minimum decryption version would give ciphertext that decrypt refuses.
        if (version < document.MinDecryptionVersion)
        {
            return TransitItemError.VersionTooOld;
        }

        stored = request.Stored(version);
        if (stored is null || stored.Destroyed || version < document.MinAvailableVersion)
        {
            stored = null;
            return TransitItemError.VersionDestroyed;
        }

        NoteVersion(request, version, requested is null or 0 ? RequestedLatest : version.ToString(CultureInfo.InvariantCulture));
        return TransitItemError.None;
    }

    private void NoteVersion(CryptoRequest request, int version, string requested)
    {
        if (request.FirstUseOf(version))
        {
            TransitKeyDocument d = request.KeyDocument;
            logger.LogTransitVersionChosen(request.Operation, request.Ctx.Mount.Path, request.Ctx.Name, version, requested, d.LatestVersion, d.MinDecryptionVersion, d.MinEncryptionVersion);
        }
    }

    private TransitItemResult Succeed(CryptoRequest request, int index, TransitItemResult result)
    {
        if (request.Items > 1)
        {
            logger.LogTransitBatchItem(request.Operation, request.Ctx.Mount.Path, request.Ctx.Name, index, "ok", result.KeyVersion);
        }

        return result;
    }

    private TransitItemResult Refuse(CryptoRequest request, int index, TransitItem item, TransitItemError error, int version)
    {
        LogItemRefused(request, index, error, version);
        return new TransitItemResult(null, null, version, item.Reference, error);
    }

    // A refusal of a single item is logged at Debug; in a batch each item is logged at Trace and the counts at Debug.
    private void LogItemRefused(CryptoRequest request, int index, TransitItemError error, int version)
    {
        string reason = ReasonCode(error);
        request.Failures[reason] = request.Failures.GetValueOrDefault(reason) + 1;
        if (request.Items > 1)
        {
            logger.LogTransitBatchItem(request.Operation, request.Ctx.Mount.Path, request.Ctx.Name, index, reason, version);
        }
        else
        {
            TransitKeyDocument d = request.KeyDocument;
            logger.LogTransitItemRefused(request.Operation, request.Ctx.Mount.Path, request.Ctx.Name, reason, version, d.LatestVersion, d.MinDecryptionVersion, d.MinEncryptionVersion);
        }
    }

    private static string ReasonCode(TransitItemError error) => error switch
    {
        TransitItemError.BadCiphertextPrefix => "bad-ciphertext-prefix",
        TransitItemError.BadCiphertextVersion => "bad-ciphertext-version",
        TransitItemError.BadCiphertextBase64 => "bad-base64",
        TransitItemError.CiphertextTooShort => "ciphertext-too-short",
        TransitItemError.VersionTooOld => "version-too-old",
        TransitItemError.VersionTooNew => "version-not-found",
        TransitItemError.VersionBelowMinEncryption => "version-below-min-encryption",
        TransitItemError.VersionDestroyed => "version-destroyed",
        TransitItemError.DecryptionFailed => "decrypt-failed",
        TransitItemError.PlaintextMissing => "plaintext-missing",
        TransitItemError.CiphertextMissing => "ciphertext-missing",
        TransitItemError.NonceNotSupported => "unsupported-field-nonce",
        _ => "ok",
    };

    // Encrypts with the version's encryption key (the first 32 bytes of its material) and formats the ciphertext.
    private static string Seal(KeyMaterial material, int version, ReadOnlySpan<byte> plaintext)
        => TransitCiphertext.Format(version, TransitCipher.Encrypt(material.Span[..TransitCipher.KeySize], plaintext));

    // Returns a version's material, unwrapped once per request: from the request, the key cache, or the material store.
    // The request owns the returned material.
    private async Task<KeyMaterial> VersionKeyAsync(CryptoRequest request, TransitStoredVersion stored, CancellationToken ct)
    {
        if (request.Keys.TryGetValue(stored.Version, out KeyMaterial? held))
        {
            return held;
        }

        KeyMaterial material = await ReadVersionAsync(request.Ctx, stored, ct).ConfigureAwait(false);
        request.Keys[stored.Version] = material;
        return material;
    }

    // Reads a version's material from the cache or the material store, verified against the freshly read key document.
    private async Task<KeyMaterial> ReadVersionAsync(Context ctx, TransitStoredVersion stored, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(stored.RecordId, out MaterialRecordId recordId))
        {
            throw IntegrityFailed();
        }

        byte[] expectedMac = Convert.FromBase64String(stored.MaterialMac);

        // The cached copy is checked against the document's MAC like an unwrapped one.
        if (cache?.TryGet(ctx.Ns.Id, recordId.Value) is { } cached)
        {
            if (cached.Length == stored.Length && CryptographicOperations.FixedTimeEquals(MetadataLayout.MaterialMac(ctx.Keys, stored.Uid, cached.Span), expectedMac))
            {
                logger.LogTransitKeyCacheUsed(ctx.Mount.Path, ctx.Name, stored.Version);
                return cached;
            }

            cached.Dispose();
            cache.Remove(ctx.Ns.Id, recordId.Value);
            logger.LogTransitKeyCacheStale(ctx.Mount.Path, ctx.Name, stored.Version);
        }
        else if (cache is { Enabled: true })
        {
            logger.LogTransitKeyCacheMissed(ctx.Mount.Path, ctx.Name, stored.Version, recordId.Value);
        }

        long start = Stopwatch.GetTimestamp();
        ProtectedRecord record = await ctx.Ns.Material.GetAsync(new MaterialPartition(ctx.Ns.Id), recordId, ct).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.TransitMaterialMissing.GetValue(c)));
        EnvelopeHeader expected = new(ctx.Ns.Id.Value, stored.Uid, stored.RecordId, ManagedObjectKind.TransitKeyVersion, string.Empty, stored.Length);
        (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected, ctx.Ns.Protector, logger, ct).ConfigureAwait(false);
        if (material.Length != EncryptionKeyLength + HmacKeyLength
            || !CryptographicOperations.FixedTimeEquals(MetadataLayout.MaterialMac(ctx.Keys, stored.Uid, material.Span), expectedMac)
            || descriptor.TransitVersion != stored.Version
            || !string.Equals(descriptor.TransitKey, ctx.Name, StringComparison.Ordinal)
            || !string.Equals(descriptor.TransitMount, ctx.Mount.Path, StringComparison.Ordinal))
        {
            material.Dispose();
            throw IntegrityFailed();
        }

        logger.LogTransitVersionUnwrapped(ctx.Mount.Path, ctx.Name, stored.Version, recordId.Value, Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2));
        cache?.Put(ctx.Ns.Id, recordId.Value, material.Span);
        return material;
    }

    private static GatewayException IntegrityFailed()
        => new(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.TransitVersionIntegrityFailed.GetValue(c)));

    // The state of one encrypt, decrypt, rewrap or datakey request: the key document read for it, the versions
    // unwrapped for it (zeroed when it ends), and its refusal counts.
    private sealed class CryptoRequest(Context ctx, TransitKeyDocument document, string operation, int items) : IDisposable
    {
        private readonly HashSet<int> versionsLogged = [];
        private Dictionary<int, TransitStoredVersion>? versions;

        public Context Ctx => ctx;

        public TransitKeyDocument KeyDocument => document;

        public string Operation => operation;

        public int Items => items;

        public long Start { get; } = Stopwatch.GetTimestamp();

        public Dictionary<int, KeyMaterial> Keys { get; } = [];

        public SortedDictionary<string, int> Failures { get; } = new(StringComparer.Ordinal);

        public TransitStoredVersion? Stored(int version)
        {
            versions ??= document.Versions.ToDictionary(v => v.Version);
            return versions.GetValueOrDefault(version);
        }

        public bool FirstUseOf(int version) => versionsLogged.Add(version);

        public void Dispose()
        {
            foreach (KeyMaterial key in Keys.Values)
            {
                key.Dispose();
            }

            Keys.Clear();
        }
    }
}
