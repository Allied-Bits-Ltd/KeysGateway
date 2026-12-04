using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Protection;

/// <summary>
/// Loads and caches the derived keys of each namespace. The namespace root key is created once, by whichever
/// gateway instance gets there first (create-if-absent), wrapped by the namespace key protector, and unwrapped once per
/// process.
/// </summary>
public sealed class NamespaceKeyring : IDisposable
{
    private const int MaxAttempts = 16;
    private static readonly ConcurrentDictionary<(string Namespace, string Check), bool> Reported = new();
    private readonly ConcurrentDictionary<NamespaceId, Lazy<Task<NamespaceKeys>>> keys = new();
    private readonly TimeProvider time;
    private readonly ILogger logger;
    private readonly bool enforceRootKeyCheck;

    /// <summary>Initializes a new instance of the <see cref="NamespaceKeyring"/> class.</summary>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger.</param>
    public NamespaceKeyring(TimeProvider time, ILogger logger)
        : this(time, logger, enforceRootKeyCheck: true)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="NamespaceKeyring"/> class.</summary>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="enforceRootKeyCheck">
    /// <see langword="false"/> only for the offline metadata rebuild, which creates a new root key on purpose and reports
    /// its check value instead.
    /// </param>
    internal NamespaceKeyring(TimeProvider time, ILogger logger, bool enforceRootKeyCheck)
    {
        this.time = time;
        this.logger = logger;
        this.enforceRootKeyCheck = enforceRootKeyCheck;
    }

    /// <summary>Returns the keys of a namespace, creating its root key on first use.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The keys.</returns>
    public Task<NamespaceKeys> GetAsync(GatewayNamespace ns, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ns);
        Lazy<Task<NamespaceKeys>> lazy = keys.GetOrAdd(ns.Id, _ => new Lazy<Task<NamespaceKeys>>(() => LoadKeysAsync(ns, CancellationToken.None)));
        bool cached = lazy.IsValueCreated;
        Task<NamespaceKeys> task = lazy.Value;
        if (task.IsFaulted || task.IsCanceled)
        {
            keys.TryRemove(new KeyValuePair<NamespaceId, Lazy<Task<NamespaceKeys>>>(ns.Id, lazy));
            logger.LogKeyringLoadFailed(ns.Id.Value, task.Exception?.InnerException?.GetType().Name ?? nameof(TaskCanceledException));
        }
        else if (cached && task.IsCompletedSuccessfully)
        {
            logger.LogKeyringHit(ns.Id.Value);
        }

        return task.WaitAsync(ct);
    }

    private async Task<NamespaceKeys> LoadKeysAsync(GatewayNamespace ns, CancellationToken ct)
    {
        MetaKey rootKey = new(new MetaPartition(ns.Id), MetadataLayout.RootKey);
        ProtectionContext context = new(ns.Id, "ns-root");
        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            MetaEntry? entry = await ns.Metadata.GetAsync(rootKey, ct).ConfigureAwait(false);
            if (entry is not null)
            {
                return Checked(ns, await UnwrapRootAsync(ns, entry, logger, ct).ConfigureAwait(false));
            }

            if (enforceRootKeyCheck && ns.Options.RootKeyCheck is not null)
            {
                logger.LogRootKeyMissingPinned(ns.Id.Value, nameof(NamespaceOptions.RootKeyCheck));
                throw MissingPinnedRoot();
            }

            using KeyMaterial fresh = KeyMaterial.Generate(32);
            WrappedKey newWrapped = await ns.Protector.WrapAsync(fresh.Memory, context, ct).ConfigureAwait(false);
            logger.LogRootKeyCreating(ns.Id.Value, newWrapped.ProviderName, newWrapped.KeyId, newWrapped.Algorithm);
            RootKeyDocument newDoc = new(newWrapped.ProviderName, newWrapped.KeyId, newWrapped.Algorithm, Convert.ToBase64String(newWrapped.Ciphertext.Span), time.GetUtcNow());
            byte[] body = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(newDoc, CoreJson.Options);
            if (await ns.Metadata.TryInsertAsync(rootKey, new MetaDocument(body, new Dictionary<string, string>(StringComparer.Ordinal)), ct).ConfigureAwait(false) is not null)
            {
                logger.LogRootKeyCreated(ns.Id.Value, newWrapped.ProviderName);
                NamespaceKeys created = new(ns.Id, fresh.Span);
                ReportIfNotPinned(ns, created.CheckValue); // a pinned namespace never gets here
                return created;
            }

            // Another instance created it first; read theirs.
            logger.LogRootKeyCreateRace(ns.Id.Value, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.RootKeyInitializationFailed.GetValue(c)));
    }

    /// <summary>
    /// Loads the keys of a namespace whose root key already exists, without creating one (used by the offline
    /// consistency check). Returns <see langword="null"/> when the namespace has no root key document.
    /// </summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The keys (the caller disposes them), or <see langword="null"/>.</returns>
    /// <exception cref="GatewayException">
    /// The root key document is malformed, cannot be unwrapped, does not match the configured
    /// <see cref="NamespaceOptions.RootKeyCheck"/>, or is missing although one is configured (IntegrityFailure).
    /// </exception>
    internal static Task<NamespaceKeys?> LoadExistingAsync(GatewayNamespace ns, CancellationToken ct)
        => LoadExistingAsync(ns, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, ct);

    /// <summary>
    /// Loads the keys of a namespace whose root key already exists, without creating one, logging the root key and pin
    /// check (Debug). Returns <see langword="null"/> when the namespace has no root key document.
    /// </summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The keys (the caller disposes them), or <see langword="null"/>.</returns>
    internal static async Task<NamespaceKeys?> LoadExistingAsync(GatewayNamespace ns, ILogger logger, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ns);
        MetaEntry? entry = await ns.Metadata.GetAsync(new MetaKey(new MetaPartition(ns.Id), MetadataLayout.RootKey), ct).ConfigureAwait(false);
        if (entry is null)
        {
            if (ns.Options.RootKeyCheck is null)
            {
                return null;
            }

            logger.LogRootKeyMissingPinned(ns.Id.Value, nameof(NamespaceOptions.RootKeyCheck));
            throw MissingPinnedRoot();
        }

        NamespaceKeys loaded = await UnwrapRootAsync(ns, entry, logger, ct).ConfigureAwait(false);
        VerifyPin(ns, loaded, logger);
        return loaded;
    }

    /// <summary>Throws (and disposes the keys) if they do not match the configured check value.</summary>
    private static void VerifyPin(GatewayNamespace ns, NamespaceKeys keys, ILogger logger)
    {
        if (ns.Options.RootKeyCheck is not { } expected)
        {
            logger.LogRootKeyPinAbsent(ns.Id.Value, nameof(NamespaceOptions.RootKeyCheck));
            return;
        }

        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(keys.CheckValue)))
        {
            keys.Dispose();
            logger.LogRootKeyPinMismatch(ns.Id.Value, nameof(NamespaceOptions.RootKeyCheck));
            throw new GatewayException(
                GatewayError.IntegrityFailure,
                new LocalizedMessage(c => CoreMessages.RootKeyCheckMismatch.Filled(c, nameof(NamespaceOptions.RootKeyCheck))));
        }

        logger.LogRootKeyPinMatched(ns.Id.Value, nameof(NamespaceOptions.RootKeyCheck));
    }

    private static GatewayException MissingPinnedRoot() => new(
        GatewayError.IntegrityFailure,
        new LocalizedMessage(c => CoreMessages.RootKeyDocumentMissingWhilePinned.Filled(c, nameof(NamespaceOptions.RootKeyCheck))));

    private static async Task<NamespaceKeys> UnwrapRootAsync(GatewayNamespace ns, MetaEntry entry, ILogger logger, CancellationToken ct)
    {
        RootKeyDocument? doc;
        try
        {
            doc = System.Text.Json.JsonSerializer.Deserialize<RootKeyDocument>(entry.Document.Body.Span, CoreJson.Options);
        }
        catch (System.Text.Json.JsonException ex)
        {
            logger.LogRootKeyDocumentMalformed(ns.Id.Value, ex.GetType().Name);
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RootKeyDocumentMalformed.GetValue(c)), ex);
        }

        if (doc is null)
        {
            logger.LogRootKeyDocumentMalformed(ns.Id.Value, "null");
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RootKeyDocumentMalformed.GetValue(c)));
        }

        WrappedKey wrapped;
        try
        {
            wrapped = new(doc.Provider, doc.KeyId, doc.Algorithm, Convert.FromBase64String(doc.Ciphertext));
        }
        catch (FormatException ex)
        {
            logger.LogRootKeyDocumentMalformed(ns.Id.Value, ex.GetType().Name);
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RootKeyDocumentMalformed.GetValue(c)), ex);
        }

        try
        {
            using KeyMaterial root = await ns.Protector.UnwrapAsync(wrapped, new ProtectionContext(ns.Id, "ns-root"), ct).ConfigureAwait(false);
            logger.LogRootKeyLoaded(ns.Id.Value, doc.Provider, doc.KeyId, doc.Algorithm, doc.Created.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
            return new NamespaceKeys(ns.Id, root.Span);
        }
        catch (CryptographicException ex)
        {
            logger.LogRootKeyUnwrapFailed(ns.Id.Value, doc.Provider, doc.KeyId, ex.GetType().Name);
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RootKeyUnwrapFailed.GetValue(c)), ex);
        }
    }

    /// <summary>Applies the configured pin, or reports the check value once per process when there is none.</summary>
    private NamespaceKeys Checked(GatewayNamespace ns, NamespaceKeys loaded)
    {
        if (enforceRootKeyCheck)
        {
            VerifyPin(ns, loaded, logger);
            ReportIfNotPinned(ns, loaded.CheckValue);
        }

        return loaded;
    }

    private void ReportIfNotPinned(GatewayNamespace ns, string checkValue)
    {
        if (enforceRootKeyCheck && ns.Options.RootKeyCheck is null && Reported.TryAdd((ns.Id.Value, checkValue), true))
        {
            logger.LogRootKeyNotPinned(ns.Id.Value, checkValue);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (Lazy<Task<NamespaceKeys>> entry in keys.Values)
        {
            if (entry.IsValueCreated && entry.Value.IsCompletedSuccessfully)
            {
                entry.Value.Result.Dispose();
            }
        }
    }
}
