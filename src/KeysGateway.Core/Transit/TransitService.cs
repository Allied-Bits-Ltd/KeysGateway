using System.Globalization;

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

/// <summary>
/// The Transit secrets engine behind the Vault-compatible API: named keys that encrypt and decrypt data for clients.
/// </summary>
/// <remarks>
/// <para>Each key is a MAC-protected key document in the metadata store, holding the version list and settings. Each
/// version's key material (an encryption key followed by a separate HMAC key) is an immutable, envelope-encrypted
/// material record. Creating and rotating a key store the new record first and then insert or advance the document by
/// compare-and-swap, so concurrent rotations give consecutive versions and a lost race leaves no record behind.</para>
/// <para>Key names are scoped to the mount: the same name in two mounts, or a KV path with that name, is a different
/// key.</para>
/// </remarks>
public sealed partial class TransitService : IDisposable
{
    /// <summary>The default maximum number of versions a key may have.</summary>
    internal const int DefaultMaxVersions = 1000;

    private const int MaxNameLength = 512;
    private const int EncryptionKeyLength = 32;
    private const int HmacKeyLength = 32;
    private const int MaxGenerations = 10000;
    private const int MaxCasAttempts = 32;
    private const int QueryPageSize = 500;
    private const string OpCreate = "create";
    private const string OpRead = "read";
    private const string OpList = "list";
    private const string OpRotate = "rotate";
    private const string OpConfig = "config";
    private const string ParamMinDecryption = "min_decryption_version";
    private const string ParamMinEncryption = "min_encryption_version";

    private readonly INamespaceRegistry registry;
    private readonly TimeProvider time;
    private readonly ILogger<TransitService> logger;
    private readonly NamespaceKeyring keyring;
    private readonly TransitKeyCache? cache;

    /// <summary>Initializes a new instance of the <see cref="TransitService"/> class.</summary>
    /// <param name="registry">The namespace registry.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger. Key material is never logged.</param>
    /// <param name="cache">The optional cache of unwrapped key versions, or <see langword="null"/>.</param>
    public TransitService(INamespaceRegistry registry, TimeProvider time, ILogger<TransitService> logger, TransitKeyCache? cache = null)
    {
        this.registry = registry;
        this.time = time;
        this.logger = logger;
        this.cache = cache;
        keyring = new NamespaceKeyring(time, logger);
    }

    /// <summary>Gets the maximum number of versions a key may have; a rotation beyond it is refused.</summary>
    internal int MaxVersions { get; init; } = DefaultMaxVersions;

    /// <summary>Creates a key with its first version, unless a key with the name exists in the mount.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="settings">The key settings; values the gateway does not implement are refused.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns><see langword="true"/> if the key was created; <see langword="false"/> if it existed and is unchanged.</returns>
    public Task<bool> CreateKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, TransitKeySettings settings, CancellationToken cancellationToken)
        => RunAsync(OpCreate, principal, mount, name, async () => (await CreateCoreAsync(principal, mount, name, settings, "explicit", cancellationToken).ConfigureAwait(false)).Created);

    /// <summary>
    /// Creates a key with its first version unless a key with the name exists in the mount, and returns the key's
    /// information either way, as Vault answers a create. Needs only <see cref="GatewayPermissions.Create"/>.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="settings">The key settings; values the gateway does not implement are refused.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The information of the new or existing key.</returns>
    public Task<TransitKeyInfo> EnsureKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, TransitKeySettings settings, CancellationToken cancellationToken)
        => RunAsync(OpCreate, principal, mount, name, async () => Info((await CreateCoreAsync(principal, mount, name, settings, "explicit", cancellationToken).ConfigureAwait(false)).Document));

    private async Task<(bool Created, TransitKeyDocument Document)> CreateCoreAsync(
        GatewayPrincipal principal, TransitMount mount, string name, TransitKeySettings settings, string origin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Create, OpCreate, cancellationToken).ConfigureAwait(false);
        TransitKeyType type = CheckSettings(ctx, settings);
        string typeName = TransitKeyTypes.Name(type);
        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (TransitKeyDocument? existing, _, int nextGeneration) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (existing is not null)
            {
                logger.LogTransitKeyExists(mount.Path, ctx.Name, existing.LatestVersion);
                return (false, existing);
            }

            DateTimeOffset now = time.GetUtcNow();
            TransitStoredVersion stored = await StoreVersionAsync(ctx, OpCreate, nextGeneration, 1, typeName, now, cancellationToken).ConfigureAwait(false);
            TransitKeyDocument document = new()
            {
                Revision = 1,
                Mount = mount.Path,
                Name = ctx.Name,
                Generation = nextGeneration,
                Type = typeName,
                LatestVersion = 1,
                Created = now,
                Updated = now,
                Versions = [stored],
            };
            MetaKey key = DocumentKey(ctx, nextGeneration);
            if (await ctx.Ns.Metadata.TryInsertAsync(key, Document(ctx, key, document), cancellationToken).ConfigureAwait(false) is not null)
            {
                logger.LogTransitKeyCreated(ctx.Name, mount.Path, typeName, 1, origin, principal.Id);
                return (true, document);
            }

            // Another writer created the key (or a generation) first; discard our record and look again.
            logger.LogTransitCasRetry(OpCreate, mount.Path, ctx.Name, attempt + 1);
            await PurgeQuietlyAsync(ctx, stored.RecordId, "lost-race", cancellationToken).ConfigureAwait(false);
        }

        throw TooManyConcurrentChanges();
    }

    /// <summary>Returns what a client may know about a key, or <see langword="null"/> if it does not exist.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The key information, or <see langword="null"/>.</returns>
    public Task<TransitKeyInfo?> ReadKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
        => RunAsync(OpRead, principal, mount, name, () => ReadCoreAsync(principal, mount, name, cancellationToken));

    private async Task<TransitKeyInfo?> ReadCoreAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.ReadMetadata, OpRead, cancellationToken).ConfigureAwait(false);
        (TransitKeyDocument? document, _, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
        if (document is null)
        {
            logger.LogTransitKeyNotFound(OpRead, mount.Path, ctx.Name);
            return null;
        }

        return Info(document);
    }

    /// <summary>Lists the names of the keys in a mount, ordered ordinally.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The key names.</returns>
    public Task<IReadOnlyList<string>> ListKeysAsync(GatewayPrincipal principal, TransitMount mount, CancellationToken cancellationToken)
        => RunAsync(OpList, principal, mount, string.Empty, () => ListCoreAsync(principal, mount, cancellationToken));

    private async Task<IReadOnlyList<string>> ListCoreAsync(GatewayPrincipal principal, TransitMount mount, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, null, GatewayPermissions.Locate, OpList, cancellationToken).ConfigureAwait(false);
        SortedSet<string> names = new(StringComparer.Ordinal);
        Dictionary<string, string> filter = new(StringComparer.Ordinal) { ["tkmount." + MetadataLayout.TransitMountHash(ctx.Keys, mount.Path)] = "1" };
        string? after = null;
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ctx.Ns.Metadata.QueryAsync(
                new MetaPartition(ctx.Ns.Id), new MetaFilter(MetadataLayout.TransitPrefix, filter), new MetaPage(after, QueryPageSize), cancellationToken).ConfigureAwait(false))
            {
                count++;
                after = entry.Key.Key;
                TransitKeyDocument document = SignedDocuments.Verify<TransitKeyDocument>(ctx.Keys, entry.Key, entry.Document.Body);
                if (!document.Deleted && string.Equals(document.Mount, mount.Path, StringComparison.Ordinal))
                {
                    names.Add(document.Name);
                }
            }

            if (count < QueryPageSize)
            {
                break;
            }
        }

        logger.LogTransitKeysListed(mount.Path, names.Count);
        return [.. names];
    }

    /// <summary>Adds a new version to a key; later encryptions use it, and older versions stay usable for decryption.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The key information after the rotation.</returns>
    public Task<TransitKeyInfo> RotateKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
        => RunAsync(OpRotate, principal, mount, name, () => RotateCoreAsync(principal, mount, name, cancellationToken));

    private async Task<TransitKeyInfo> RotateCoreAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Lifecycle, OpRotate, cancellationToken).ConfigureAwait(false);
        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (TransitKeyDocument? document, ETag tag, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (document is null)
            {
                throw KeyNotFound(ctx, OpRotate);
            }

            if (document.Versions.Count >= MaxVersions)
            {
                logger.LogTransitTooManyVersions(mount.Path, ctx.Name, document.Versions.Count, MaxVersions);
                int max = MaxVersions;
                throw Invalid(new LocalizedMessage(c => CoreMessages.TransitTooManyVersions.Filled(c, max)));
            }

            DateTimeOffset now = time.GetUtcNow();
            int version = document.LatestVersion + 1;
            TransitStoredVersion stored = await StoreVersionAsync(ctx, OpRotate, document.Generation, version, document.Type, now, cancellationToken).ConfigureAwait(false);
            TransitKeyDocument updated = document with
            {
                Revision = document.Revision + 1,
                LatestVersion = version,
                Updated = now,
                Versions = [.. document.Versions, stored],
            };
            MetaKey key = DocumentKey(ctx, document.Generation);
            if (await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, updated), tag, cancellationToken).ConfigureAwait(false) is not null)
            {
                logger.LogTransitKeyRotated(ctx.Name, mount.Path, version, principal.Id);
                return Info(updated);
            }

            // Another writer won; discard our record and retry against the new state.
            logger.LogTransitCasRetry(OpRotate, mount.Path, ctx.Name, attempt + 1);
            await PurgeQuietlyAsync(ctx, stored.RecordId, "lost-race", cancellationToken).ConfigureAwait(false);
        }

        throw TooManyConcurrentChanges();
    }

    /// <summary>Changes a key's settings (Vault <c>keys/&lt;name&gt;/config</c>).</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="change">The settings to change.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The key information after the change.</returns>
    public Task<TransitKeyInfo> ConfigureKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, TransitKeyConfigChange change, CancellationToken cancellationToken)
        => RunAsync(OpConfig, principal, mount, name, () => ConfigureCoreAsync(principal, mount, name, change, cancellationToken));

    private async Task<TransitKeyInfo> ConfigureCoreAsync(
        GatewayPrincipal principal, TransitMount mount, string name, TransitKeyConfigChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Lifecycle, OpConfig, cancellationToken).ConfigureAwait(false);
        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (TransitKeyDocument? document, ETag tag, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (document is null)
            {
                throw KeyNotFound(ctx, OpConfig);
            }

            // As Vault, the key is looked up before the settings are checked.
            RefuseIf(ctx, OpConfig, change.Exportable == true, "exportable");
            RefuseIf(ctx, OpConfig, change.AllowPlaintextBackup == true, "allow_plaintext_backup");
            RefuseIf(ctx, OpConfig, change.AutoRotatePeriodSeconds is not null and not 0, "auto_rotate_period");

            TransitKeyDocument updated = ApplyConfig(ctx, document, change);
            if (updated == document)
            {
                logger.LogTransitConfigUnchanged(mount.Path, ctx.Name);
                return Info(document);
            }

            updated = updated with { Revision = document.Revision + 1, Updated = time.GetUtcNow() };
            MetaKey key = DocumentKey(ctx, document.Generation);
            if (await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, updated), tag, cancellationToken).ConfigureAwait(false) is not null)
            {
                if (logger.IsEnabled(LogLevel.Information))
                {
                    logger.LogTransitKeyConfigChanged(ctx.Name, mount.Path, principal.Id, Changes(document, updated));
                }

                return Info(updated);
            }

            logger.LogTransitCasRetry(OpConfig, mount.Path, ctx.Name, attempt + 1);
        }

        throw TooManyConcurrentChanges();
    }

    /// <inheritdoc/>
    public void Dispose() => keyring.Dispose();

    // Applies the version rules of a config change: min_decryption_version 1..latest (0 counts as 1);
    // min_encryption_version 0 or min_decryption_version..latest. A value that does not change is not checked against
    // the latest version.
    private TransitKeyDocument ApplyConfig(Context ctx, TransitKeyDocument document, TransitKeyConfigChange change)
    {
        int minDecryption = document.MinDecryptionVersion;
        if (change.MinDecryptionVersion is int requestedDecryption)
        {
            CheckMinVersion(ctx, document, ParamMinDecryption, requestedDecryption);
            minDecryption = Math.Max(requestedDecryption, 1);
        }

        int minEncryption = document.MinEncryptionVersion;
        if (change.MinEncryptionVersion is int requestedEncryption)
        {
            CheckMinVersion(ctx, document, ParamMinEncryption, requestedEncryption);
            minEncryption = requestedEncryption;
        }

        if (minEncryption > 0 && minEncryption < minDecryption)
        {
            logger.LogTransitConfigRefused(ctx.Mount.Path, ctx.Name, "below-min-decryption", ParamMinEncryption, minEncryption, document.LatestVersion, minDecryption);
            throw new GatewayException(
                GatewayError.InvalidRequest,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"cannot set min encryption/decryption values; min encryption version of {minEncryption} must be greater than or equal to min decryption version of {minDecryption}")); // fixed text: Vault-compatible error that clients match on
        }

        return document with
        {
            MinDecryptionVersion = minDecryption,
            MinEncryptionVersion = minEncryption,
            DeletionAllowed = change.DeletionAllowed ?? document.DeletionAllowed,
        };
    }

    private void CheckMinVersion(Context ctx, TransitKeyDocument document, string parameter, int value)
    {
        if (value < 0)
        {
            logger.LogTransitConfigRefused(ctx.Mount.Path, ctx.Name, "negative", parameter, value, document.LatestVersion, document.MinDecryptionVersion);
            throw new GatewayException(GatewayError.InvalidRequest, $"min {VersionKind(parameter)} version cannot be negative"); // fixed text: Vault-compatible error that clients match on
        }

        int current = string.Equals(parameter, ParamMinDecryption, StringComparison.Ordinal) ? document.MinDecryptionVersion : document.MinEncryptionVersion;
        if (value != current && value > document.LatestVersion)
        {
            logger.LogTransitConfigRefused(ctx.Mount.Path, ctx.Name, "above-latest", parameter, value, document.LatestVersion, document.MinDecryptionVersion);
            throw new GatewayException(
                GatewayError.InvalidRequest,
                string.Create(CultureInfo.InvariantCulture, $"cannot set min {VersionKind(parameter)} version of {value}, latest key version is {document.LatestVersion}")); // fixed text: Vault-compatible error that clients match on
        }
    }

    // "decryption" or "encryption", as Vault's config errors name the setting.
    private static string VersionKind(string parameter) => string.Equals(parameter, ParamMinDecryption, StringComparison.Ordinal) ? "decryption" : "encryption";

    // Describes the changed settings for the config-changed event: "name old -> new", separated by "; ".
    private static string Changes(TransitKeyDocument before, TransitKeyDocument after)
    {
        List<string> changes = [];
        Add(ParamMinDecryption, before.MinDecryptionVersion, after.MinDecryptionVersion);
        Add(ParamMinEncryption, before.MinEncryptionVersion, after.MinEncryptionVersion);
        if (before.DeletionAllowed != after.DeletionAllowed)
        {
            changes.Add(string.Create(CultureInfo.InvariantCulture, $"deletion_allowed {Flag(before.DeletionAllowed)} -> {Flag(after.DeletionAllowed)}"));
        }

        return string.Join("; ", changes);

        void Add(string parameter, int old, int now)
        {
            if (old != now)
            {
                changes.Add(string.Create(CultureInfo.InvariantCulture, $"{parameter} {old} -> {now}"));
            }
        }

        static string Flag(bool value) => value ? "true" : "false";
    }

    // Refuses settings the gateway does not implement, and returns the key type.
    private TransitKeyType CheckSettings(Context ctx, TransitKeySettings settings)
    {
        string? typeName = settings.Type;

        // Vault checks this combination before the type.
        if (settings.ConvergentEncryption && !settings.Derived)
        {
            logger.LogTransitUnsupportedSetting(OpCreate, ctx.Mount.Path, ctx.Name, "convergent_encryption");
            throw new GatewayException(GatewayError.InvalidRequest, "convergent encryption requires derivation to be enabled"); // fixed text: Vault-compatible error that clients match on
        }

        switch (TransitKeyTypes.Lookup(typeName, out TransitKeyType type))
        {
            case TransitKeyTypeLookup.KnownUnsupported:
                logger.LogTransitUnsupportedSetting(OpCreate, ctx.Mount.Path, ctx.Name, "type");
                throw Invalid(new LocalizedMessage(c => CoreMessages.TransitKeyTypeNotSupported.Filled(c, typeName!)));
            case TransitKeyTypeLookup.Unknown:
                logger.LogTransitUnsupportedSetting(OpCreate, ctx.Mount.Path, ctx.Name, "type");
                throw new GatewayException(GatewayError.InvalidRequest, "unknown key type " + typeName); // fixed text: Vault-compatible error that clients match on
        }

        RefuseIf(ctx, OpCreate, settings.Derived, "derived");
        RefuseIf(ctx, OpCreate, settings.ConvergentEncryption, "convergent_encryption");
        RefuseIf(ctx, OpCreate, settings.Exportable, "exportable");
        RefuseIf(ctx, OpCreate, settings.AllowPlaintextBackup, "allow_plaintext_backup");
        RefuseIf(ctx, OpCreate, settings.AutoRotatePeriodSeconds != 0, "auto_rotate_period");
        return type;
    }

    private void RefuseIf(Context ctx, string operation, bool condition, string parameter)
    {
        if (condition)
        {
            logger.LogTransitUnsupportedSetting(operation, ctx.Mount.Path, ctx.Name, parameter);
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitSettingNotSupported.Filled(c, parameter)));
        }
    }

    /// <summary>Runs an operation and logs a refusal (any <see cref="GatewayException"/>) with its reason.</summary>
    private async Task<T> RunAsync<T>(string operation, GatewayPrincipal principal, TransitMount mount, string name, Func<Task<T>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch (GatewayException ex)
        {
            logger.LogTransitOperationRefused(operation, principal?.Id, mount?.Path, name, ex.Error, ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Validates a key name like one segment of a KV path: 1 to 512 characters, no '/', not '.' or '..', no control
    /// characters.
    /// </summary>
    /// <param name="name">The key name.</param>
    /// <returns>The name.</returns>
    internal static string ValidateName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Length == 0)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitKeyNameEmpty.GetValue(c)));
        }

        if (name.Length > MaxNameLength)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitKeyNameTooLong.Filled(c, MaxNameLength)));
        }

        if (name.Contains('/', StringComparison.Ordinal) || name is "." or ".." || name.Any(char.IsControl))
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.TransitKeyNameInvalid.GetValue(c)));
        }

        return name;
    }

    private static GatewayException Invalid(LocalizedMessage message) => new(GatewayError.InvalidRequest, message);

    private static GatewayException TooManyConcurrentChanges()
        => new(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.TransitTooManyConcurrentChanges.GetValue(c)));

    private GatewayException KeyNotFound(Context ctx, string operation)
    {
        logger.LogTransitKeyNotFound(operation, ctx.Mount.Path, ctx.Name);
        return new GatewayException(GatewayError.InvalidRequest, operation switch
        {
            OpRotate => "key not found", // fixed text: Vault-compatible error that clients match on
            OpConfig => "no existing key named " + ctx.Name + " could be found", // fixed text: Vault-compatible error that clients match on
            _ => "encryption key not found", // fixed text: Vault-compatible error that clients match on
        });
    }

    private static TransitKeyInfo Info(TransitKeyDocument d) => new(
        d.Name,
        d.Type,
        [.. d.Versions.Select(v => (v.Version, v.Created))],
        d.LatestVersion,
        d.MinDecryptionVersion,
        d.MinEncryptionVersion,
        d.MinAvailableVersion,
        d.DeletionAllowed,
        d.Derived,
        d.Exportable,
        d.AllowPlaintextBackup,
        d.ConvergentEncryption,
        d.ConvergentVersion,
        d.Kdf,
        d.AutoRotatePeriodSeconds);

    private static MetaKey DocumentKey(Context ctx, int generation) => MetadataLayout.TransitKeyKey(ctx.Ns.Id, ctx.NameHash, generation);

    private static MetaDocument Document(Context ctx, MetaKey key, TransitKeyDocument document) => MetadataLayout.TransitDocument(ctx.Keys, key, document);

    // Checks the permission and the namespace, validates the name (null for operations on the whole mount) and opens the
    // namespace's keys.
    private async Task<Context> OpenAsync(
        GatewayPrincipal principal, TransitMount mount, string? name, GatewayPermissions permission, string operation, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(mount);
        if ((principal.Permissions & permission) != permission)
        {
            logger.LogTransitPermissionMissing(operation, principal.Id, (permission & ~principal.Permissions).ToString(), principal.Permissions.ToString());
        }

        principal.Demand(permission);
        if (principal.Namespace != mount.Namespace)
        {
            logger.LogTransitNamespaceMismatch(operation, principal.Id, principal.Namespace.Value, mount.Path, mount.Namespace.Value);
            throw new GatewayException(GatewayError.PermissionDenied, "permission denied"); // fixed text: Vault-compatible error that clients match on
        }

        string validated = name is null ? string.Empty : ValidateName(name);
        GatewayNamespace ns = registry.GetNamespace(mount.Namespace);
        logger.LogTransitOperationStarted(operation, principal.Id, mount.Path, ns.Id.Value, validated, ns.Protector.Capabilities.ProviderName, ns.Material.Capabilities.ProviderName);
        NamespaceKeys keys = await keyring.GetAsync(ns, ct).ConfigureAwait(false);
        string nameHash = name is null ? string.Empty : MetadataLayout.TransitNameHash(keys, mount.Path, validated);
        return new Context(ns, keys, mount, validated, nameHash);
    }

    // Finds the live generation of the key document: the last one, unless its key was deleted.
    private async Task<(TransitKeyDocument? Document, ETag Tag, int NextGeneration)> LoadLiveAsync(Context ctx, CancellationToken ct)
    {
        TransitKeyDocument? live = null;
        ETag liveTag = default;
        int g = 1;
        for (; g <= MaxGenerations; g++)
        {
            MetaKey key = DocumentKey(ctx, g);
            MetaEntry? entry = await ctx.Ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
            if (entry is null)
            {
                break;
            }

            TransitKeyDocument document = SignedDocuments.Verify<TransitKeyDocument>(ctx.Keys, key, entry.Document.Body);
            if (!string.Equals(document.Mount, ctx.Mount.Path, StringComparison.Ordinal) || !string.Equals(document.Name, ctx.Name, StringComparison.Ordinal)
                || document.Generation != g)
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.TransitKeyDocumentMismatch.GetValue(c)));
            }

            if (document.Deleted)
            {
                live = null;
                liveTag = default;
            }
            else
            {
                live = document;
                liveTag = entry.ETag;
            }
        }

        if (live is null)
        {
            logger.LogTransitKeyAbsent(ctx.Mount.Path, ctx.Name, g - 1);
        }
        else
        {
            logger.LogTransitKeyLoaded(ctx.Mount.Path, ctx.Name, live.Generation, live.LatestVersion, live.Versions.Count);
        }

        return (live, liveTag, g);
    }

    // Generates a version's material (encryption key followed by HMAC key) and stores it as a new material record.
    private async Task<TransitStoredVersion> StoreVersionAsync(Context ctx, string operation, int generation, int version, string typeName, DateTimeOffset now, CancellationToken ct)
    {
        using KeyMaterial material = KeyMaterial.Generate(EncryptionKeyLength + HmacKeyLength);
        ObjectId uid = ObjectId.New();
        MaterialRecordId recordId = MaterialRecordId.New();
        EnvelopeHeader header = new(ctx.Ns.Id.Value, uid.Value, recordId.Value, ManagedObjectKind.TransitKeyVersion, string.Empty, material.Length);
        SealedDescriptor descriptor = new()
        {
            Created = now,
            InitialState = ObjectState.Active,
            TransitMount = ctx.Mount.Path,
            TransitKey = ctx.Name,
            TransitVersion = version,
            TransitGeneration = generation,
            TransitKeyType = typeName,
        };
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(header, descriptor, material.Memory, ctx.Ns.Protector, logger, ct).ConfigureAwait(false);
        if (record.Payload.Length > ctx.Ns.Material.Capabilities.MaxRecordSize)
        {
            throw new GatewayException(GatewayError.TooLarge, new LocalizedMessage(c => CoreMessages.TransitKeyMaterialTooLarge.GetValue(c)));
        }

        await ctx.Ns.Material.PutAsync(new MaterialPartition(ctx.Ns.Id), recordId, record, ct).ConfigureAwait(false);
        logger.LogTransitVersionStored(operation, ctx.Mount.Path, ctx.Name, version, recordId.Value, material.Length);
        return new TransitStoredVersion
        {
            Version = version,
            Uid = uid.Value,
            RecordId = recordId.Value,
            MaterialMac = Convert.ToBase64String(MetadataLayout.MaterialMac(ctx.Keys, uid.Value, material.Span)),
            Length = material.Length,
            Created = now,
        };
    }

    private async Task PurgeQuietlyAsync(Context ctx, string recordId, string reason, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(recordId, out MaterialRecordId id))
        {
            return;
        }

        cache?.Remove(ctx.Ns.Id, id.Value);
        try
        {
            await ctx.Ns.Material.ScheduleDeletionAsync(new MaterialPartition(ctx.Ns.Id), id, DeletionMode.Purge, ct).ConfigureAwait(false);
            logger.LogTransitRecordDiscarded(ctx.Mount.Path, id.Value, reason);
        }
        catch (Exception ex) when (ex is StorageConflictException or StorageUnavailableException)
        {
            logger.LogTransitCleanupDeferred(ctx.Mount.Path, ex.GetType().Name);
        }
    }

    private sealed record Context(GatewayNamespace Ns, NamespaceKeys Keys, TransitMount Mount, string Name, string NameHash);
}
