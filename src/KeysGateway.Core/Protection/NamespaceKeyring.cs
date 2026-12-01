using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Protection;

/// <summary>
/// Loads and caches the derived keys of each namespace. The namespace root key is created once, by whichever
/// gateway instance gets there first (create-if-absent), wrapped by the namespace key protector, and unwrapped once per
/// process.
/// </summary>
public sealed partial class NamespaceKeyring : IDisposable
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
        Task<NamespaceKeys> task = lazy.Value;
        if (task.IsFaulted || task.IsCanceled)
        {
            keys.TryRemove(new KeyValuePair<NamespaceId, Lazy<Task<NamespaceKeys>>>(ns.Id, lazy));
        }

        return task.WaitAsync(ct);
    }

    private async Task<NamespaceKeys> LoadKeysAsync(GatewayNamespace ns, CancellationToken ct)
    {
        MetaKey rootKey = new(new MetaPartition(ns.Id), "ns:root");
        ProtectionContext context = new(ns.Id, "ns-root");
        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            MetaEntry? entry = await ns.Metadata.GetAsync(rootKey, ct).ConfigureAwait(false);
            if (entry is not null)
            {
                return Checked(ns, await UnwrapRootAsync(ns, entry, ct).ConfigureAwait(false));
            }

            if (enforceRootKeyCheck && ns.Options.RootKeyCheck is not null)
            {
                throw MissingPinnedRoot();
            }

            using KeyMaterial fresh = KeyMaterial.Generate(32);
            WrappedKey newWrapped = await ns.Protector.WrapAsync(fresh.Memory, context, ct).ConfigureAwait(false);
            RootKeyDocument newDoc = new(newWrapped.ProviderName, newWrapped.KeyId, newWrapped.Algorithm, Convert.ToBase64String(newWrapped.Ciphertext.Span), time.GetUtcNow());
            byte[] body = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(newDoc, CoreJson.Options);
            if (await ns.Metadata.TryInsertAsync(rootKey, new MetaDocument(body, new Dictionary<string, string>(StringComparer.Ordinal)), ct).ConfigureAwait(false) is not null)
            {
                LogRootKeyCreated(ns.Id.Value, newWrapped.ProviderName);
                NamespaceKeys created = new(ns.Id, fresh.Span);
                ReportIfNotPinned(ns, created.CheckValue); // a pinned namespace never gets here
                return created;
            }

            // Another instance created it first; read theirs.
        }

        throw new GatewayException(GatewayError.Conflict, "The namespace root key could not be initialized.");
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
    internal static async Task<NamespaceKeys?> LoadExistingAsync(GatewayNamespace ns, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ns);
        MetaEntry? entry = await ns.Metadata.GetAsync(new MetaKey(new MetaPartition(ns.Id), "ns:root"), ct).ConfigureAwait(false);
        if (entry is null)
        {
            return ns.Options.RootKeyCheck is null ? null : throw MissingPinnedRoot();
        }

        NamespaceKeys loaded = await UnwrapRootAsync(ns, entry, ct).ConfigureAwait(false);
        VerifyPin(ns, loaded);
        return loaded;
    }

    /// <summary>Throws (and disposes the keys) if they do not match the configured check value.</summary>
    private static void VerifyPin(GatewayNamespace ns, NamespaceKeys keys)
    {
        if (ns.Options.RootKeyCheck is { } expected
            && !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(keys.CheckValue)))
        {
            keys.Dispose();
            throw new GatewayException(
                GatewayError.IntegrityFailure,
                "The namespace root key does not match the configured RootKeyCheck; the root key document may have been replaced.");
        }
    }

    private static GatewayException MissingPinnedRoot() => new(
        GatewayError.IntegrityFailure,
        "The namespace root key document is missing although a RootKeyCheck is configured; no new root key is created.");

    private static async Task<NamespaceKeys> UnwrapRootAsync(GatewayNamespace ns, MetaEntry entry, CancellationToken ct)
    {
        RootKeyDocument doc;
        try
        {
            doc = System.Text.Json.JsonSerializer.Deserialize<RootKeyDocument>(entry.Document.Body.Span, CoreJson.Options)
                ?? throw new GatewayException(GatewayError.IntegrityFailure, "The namespace root key document is malformed.");
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, "The namespace root key document is malformed.", ex);
        }

        WrappedKey wrapped;
        try
        {
            wrapped = new(doc.Provider, doc.KeyId, doc.Algorithm, Convert.FromBase64String(doc.Ciphertext));
        }
        catch (FormatException ex)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, "The namespace root key document is malformed.", ex);
        }

        try
        {
            using KeyMaterial root = await ns.Protector.UnwrapAsync(wrapped, new ProtectionContext(ns.Id, "ns-root"), ct).ConfigureAwait(false);
            return new NamespaceKeys(ns.Id, root.Span);
        }
        catch (CryptographicException ex)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, "The namespace root key could not be unwrapped.", ex);
        }
    }

    /// <summary>Applies the configured pin, or reports the check value once per process when there is none.</summary>
    private NamespaceKeys Checked(GatewayNamespace ns, NamespaceKeys loaded)
    {
        if (enforceRootKeyCheck)
        {
            VerifyPin(ns, loaded);
            ReportIfNotPinned(ns, loaded.CheckValue);
        }

        return loaded;
    }

    private void ReportIfNotPinned(GatewayNamespace ns, string checkValue)
    {
        if (enforceRootKeyCheck && ns.Options.RootKeyCheck is null && Reported.TryAdd((ns.Id.Value, checkValue), true))
        {
            LogRootKeyNotPinned(ns.Id.Value, checkValue);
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

    [LoggerMessage(EventId = 1011, Level = LogLevel.Information, Message = "Created namespace root key for {Namespace} with protector {Provider}")]
    private partial void LogRootKeyCreated(string @namespace, string provider);

    [LoggerMessage(
        EventId = 1010,
        Level = LogLevel.Warning,
        Message = "The root key of namespace {Namespace} is not pinned. To detect a replaced root key document, set RootKeyCheck of this namespace to {CheckValue}")]
    private partial void LogRootKeyNotPinned(string @namespace, string checkValue);
}
