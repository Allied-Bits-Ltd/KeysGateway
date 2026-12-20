using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Private helpers are ordered by the flow they implement rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Core.Kv;

/// <summary>
/// The KV v2 secret service behind the Vault-compatible API.
/// </summary>
/// <remarks>
/// <para>Each KV path is a MAC-protected container document in the metadata store, holding the version list and
/// settings. Each version's data is an immutable, envelope-encrypted material record. A write stores the new record and
/// then advances the container by compare-and-swap, so concurrent writers and check-and-set behave exactly once. The
/// record of a lost race is purged at once; after a container write that failed with an error, only once a fence has made
/// sure that the write cannot take effect any more (see <see cref="LeftoverFence"/>).</para>
/// <para>Deleting a secret's metadata ends the container's generation; a later write starts a new generation.</para>
/// </remarks>
public sealed class KvService : IDisposable
{
    /// <summary>
    /// The highest version number a secret can reach; a write beyond it is refused, so that the number never overflows.
    /// A metadata rebuild refuses records with a higher version.
    /// </summary>
    internal const int MaxVersionNumber = 1 << 30;

    private const int DefaultMaxVersions = 10;

    // The most trimmed versions a container keeps while their material waits for the destroy policy's grace period.
    internal const int MaxTrimmedPending = 100;
    private const int MaxGenerations = 10000;
    private const int MaxCasAttempts = 32;
    private const int QueryPageSize = 500;
    private const string OpRead = "read";
    private const string OpWrite = "write";
    private const string OpGetMetadata = "get-metadata";
    private const string OpSoftDelete = "soft-delete";
    private const string OpUndelete = "undelete";
    private const string OpDestroy = "destroy";
    private const string OpDeleteMetadata = "delete-metadata";
    private const string OpUpdateMetadata = "update-metadata";
    private const string OpList = "list";
    private const string OpReadConfig = "read-config";
    private const string Engine = "kv";

    private readonly INamespaceRegistry registry;
    private readonly TimeProvider time;
    private readonly ILogger<KvService> logger;
    private readonly NamespaceKeyring keyring;
    private readonly PlaintextCache? plaintextCache;
    private readonly LeftoverQueue leftovers = new();

    /// <summary>Initializes a new instance of the <see cref="KvService"/> class.</summary>
    /// <param name="registry">The namespace registry.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger. Secret data is never logged.</param>
    /// <param name="plaintextCache">The optional plaintext cache, or <see langword="null"/>.</param>
    public KvService(INamespaceRegistry registry, TimeProvider time, ILogger<KvService> logger, PlaintextCache? plaintextCache = null)
    {
        this.registry = registry;
        this.time = time;
        this.logger = logger;
        this.plaintextCache = plaintextCache;
        keyring = new NamespaceKeyring(time, logger);
    }

    /// <summary>
    /// Gets the most material records that failed writes may leave to the reconciler at a time (see
    /// <see cref="LeftoverQueue"/>); beyond it a record is not tracked.
    /// </summary>
    internal int LeftoverCapacity
    {
        get => leftovers.Capacity;
        init => leftovers = new LeftoverQueue(value);
    }

    /// <summary>Reads a version of a secret.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path within the mount.</param>
    /// <param name="version">The version, or <see langword="null"/>/0 for the latest.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The version, with data unless deleted or destroyed; <see langword="null"/> if the secret or version does not exist.</returns>
    public Task<KvReadResult?> ReadAsync(GatewayPrincipal principal, KvMount mount, string path, int? version, CancellationToken cancellationToken)
        => RunAsync(OpRead, principal, mount, path, () => ReadCoreAsync(principal, mount, path, version, cancellationToken));

    private async Task<KvReadResult?> ReadCoreAsync(GatewayPrincipal principal, KvMount mount, string path, int? version, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, path, GatewayPermissions.Read, OpRead, cancellationToken).ConfigureAwait(false);
        (KvContainer? container, _, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
        if (container is null || container.CurrentVersion == 0)
        {
            logger.LogKvSecretAbsent(OpRead, mount.Path, ctx.Path);
            return null;
        }

        int wanted = version is null or 0 ? container.CurrentVersion : version.Value;
        KvStoredVersion? stored = container.Versions.FirstOrDefault(v => v.Version == wanted);
        if (stored is null)
        {
            logger.LogKvVersionNotFound(mount.Path, ctx.Path, wanted, container.CurrentVersion);
            return null;
        }

        logger.LogKvVersionSelected(mount.Path, ctx.Path, version ?? 0, wanted, container.CurrentVersion);
        KvVersionMetadata meta = Meta(stored);
        if (stored.Destroyed || stored.DeletionTime is not null)
        {
            logger.LogKvVersionDeleted(mount.Path, ctx.Path, wanted, stored.Destroyed ? "destroyed" : "deleted");
            return new KvReadResult(meta, null, container.CustomMetadata);
        }

        KeyMaterial data = await ReadMaterialAsync(ctx, container, stored, cancellationToken).ConfigureAwait(false);
        logger.LogKvRead(mount.Path, wanted, principal.Id);
        return new KvReadResult(meta, data, container.CustomMetadata);
    }

    /// <summary>Writes a new version of a secret.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="data">The secret data: the client's JSON object, stored byte for byte.</param>
    /// <param name="cas">The check-and-set value: 0 = only if the secret does not exist; n = only if the current version is n.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new version's metadata.</returns>
    public Task<KvVersionMetadata> WriteAsync(
        GatewayPrincipal principal, KvMount mount, string path, ReadOnlyMemory<byte> data, int? cas, CancellationToken cancellationToken)
        => RunAsync(OpWrite, principal, mount, path, () => WriteCoreAsync(principal, mount, path, data, cas, casFromClient: true, cancellationToken));

    /// <summary>
    /// Writes a new version of a secret with a check-and-set value the caller chose itself (a PATCH applies its change to
    /// the version it read). Where check-and-set is required, such a value does not count as the client's own.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="data">The secret data.</param>
    /// <param name="cas">The check-and-set value.</param>
    /// <param name="casFromClient">Whether the client gave <paramref name="cas"/> (options.cas).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new version's metadata.</returns>
    public Task<KvVersionMetadata> WriteAsync(
        GatewayPrincipal principal, KvMount mount, string path, ReadOnlyMemory<byte> data, int cas, bool casFromClient, CancellationToken cancellationToken)
        => RunAsync(OpWrite, principal, mount, path, () => WriteCoreAsync(principal, mount, path, data, cas, casFromClient, cancellationToken));

    private async Task<KvVersionMetadata> WriteCoreAsync(
        GatewayPrincipal principal, KvMount mount, string path, ReadOnlyMemory<byte> data, int? cas, bool casFromClient, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, path, GatewayPermissions.Create, OpWrite, cancellationToken).ConfigureAwait(false);
        if (data.IsEmpty)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.KvNoData.GetValue(c)));
        }

        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (KvContainer? container, ETag tag, int nextGeneration) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            int current = container?.CurrentVersion ?? 0;
            CheckWriteAllowed(ctx, container, cas, casFromClient);
            if (current >= MaxVersionNumber)
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.KvVersionLimitReached.Filled(c, MaxVersionNumber)));
            }

            DateTimeOffset now = time.GetUtcNow();
            int newVersion = current + 1;
            KvStoredVersion stored = await StoreVersionAsync(ctx, newVersion, data, now, cancellationToken).ConfigureAwait(false);
            logger.LogKvVersionStored(mount.Path, ctx.Path, newVersion, stored.RecordId, data.Length);

            KvContainer updated;
            if (container is null)
            {
                updated = new KvContainer
                {
                    Revision = 1,
                    Mount = mount.Path,
                    Path = ctx.Path,
                    Generation = nextGeneration,
                    CurrentVersion = newVersion,
                    Created = now,
                    Updated = now,
                    Versions = [stored],
                };
            }
            else
            {
                List<KvStoredVersion> versions = [.. container.Versions, stored];
                updated = container with { Revision = container.Revision + 1, CurrentVersion = newVersion, Updated = now, Versions = versions };
            }

            (updated, List<KvStoredVersion> trimmed) = Trim(updated, mount, ctx.Ns.Options.DestroyPolicy, now);
            if (trimmed.Count > 0)
            {
                logger.LogKvVersionsTrimmed(mount.Path, ctx.Path, trimmed.Count, updated.Versions.Count, ctx.Ns.Options.DestroyPolicy.Mode.ToString());
            }

            MetaKey key = ContainerKey(ctx, updated.Generation);
            MetaDocument doc = Document(ctx, key, updated);
            ETag? result;
            try
            {
                result = container is null
                    ? await ctx.Ns.Metadata.TryInsertAsync(key, doc, cancellationToken).ConfigureAwait(false)
                    : await ctx.Ns.Metadata.TryReplaceAsync(key, doc, tag, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is StorageUnavailableException or StorageConflictException or TimeoutException or OperationCanceledException)
            {
                await DiscardAfterFailedWriteAsync(ctx, key, updated, container is null ? doc : null, stored, ex).ConfigureAwait(false);
                throw;
            }

            if (result is null)
            {
                // Another writer won; discard our record and retry against the new state.
                logger.LogKvCasRetry(OpWrite, mount.Path, ctx.Path, attempt + 1);
                await DiscardAsync(ctx.Ns, mount.Path, key, stored.RecordId, "lost-race").ConfigureAwait(false);
                continue;
            }

            if (trimmed.Count > 0)
            {
                // Trimmed versions follow the namespace's destroy policy, like a Destroy: their plaintext is
                // dropped now; their material is tagged and deleted when the policy says, never purged at once.
                await RetireNowAsync(ctx, key, trimmed, cancellationToken).ConfigureAwait(false);
            }

            logger.LogKvWritten(mount.Path, newVersion, principal.Id);
            return Meta(stored);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.KvTooManyConcurrentWrites.GetValue(c)));
    }

    /// <summary>Returns the metadata of a secret, or <see langword="null"/> if it does not exist.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The metadata.</returns>
    public Task<KvSecretMetadata?> GetMetadataAsync(GatewayPrincipal principal, KvMount mount, string path, CancellationToken cancellationToken)
        => RunAsync(OpGetMetadata, principal, mount, path, () => GetMetadataCoreAsync(principal, mount, path, cancellationToken));

    private async Task<KvSecretMetadata?> GetMetadataCoreAsync(GatewayPrincipal principal, KvMount mount, string path, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, path, GatewayPermissions.ReadMetadata, OpGetMetadata, cancellationToken).ConfigureAwait(false);
        (KvContainer? container, _, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
        if (container is null)
        {
            logger.LogKvSecretAbsent(OpGetMetadata, mount.Path, ctx.Path);
            return null;
        }

        // As Vault: 0 until versions have been pruned (max_versions), then the oldest version still kept.
        int oldest = container.Versions.Count == 0 || container.Versions[0].Version <= 1 ? 0 : container.Versions[0].Version;
        return new KvSecretMetadata
        {
            Path = container.Path,
            CurrentVersion = container.CurrentVersion,
            OldestVersion = oldest,
            MaxVersions = container.MaxVersions,
            CasRequired = container.CasRequired,
            Created = container.Created,
            Updated = container.Updated,
            CustomMetadata = container.CustomMetadata,
            Versions = [.. container.Versions.Select(Meta)],
        };
    }

    /// <summary>
    /// Soft-deletes versions (Vault <c>DELETE data/</c> for the latest version, <c>delete/</c> for listed versions).
    /// The data stays recoverable with <see cref="UndeleteAsync"/>.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="versions">The versions, or empty for the latest.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task SoftDeleteAsync(GatewayPrincipal principal, KvMount mount, string path, IReadOnlyCollection<int> versions, CancellationToken cancellationToken)
        => RunAsync(OpSoftDelete, principal, mount, path, () => UpdateVersionsAsync(
            principal, mount, path, versions, GatewayPermissions.Lifecycle, OpSoftDelete, (_, v, now) => v.Destroyed || v.DeletionTime is not null ? v : v with { DeletionTime = now }, cancellationToken));

    /// <summary>Restores soft-deleted versions (Vault <c>undelete/</c>).</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="versions">The versions.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task UndeleteAsync(GatewayPrincipal principal, KvMount mount, string path, IReadOnlyCollection<int> versions, CancellationToken cancellationToken)
        => RunAsync(OpUndelete, principal, mount, path, () => UpdateVersionsAsync(
            principal, mount, path, versions, GatewayPermissions.Lifecycle, OpUndelete, (_, v, _) => v.Destroyed ? v : v with { DeletionTime = null }, cancellationToken));

    /// <summary>
    /// Destroys versions permanently (Vault <c>destroy/</c>). Requires the Destroy permission and a namespace that allows
    /// destruction. The material records are tagged as destroyed and scheduled for backend deletion.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="versions">The versions.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task DestroyAsync(GatewayPrincipal principal, KvMount mount, string path, IReadOnlyCollection<int> versions, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(versions);
        return RunAsync(OpDestroy, principal, mount, path, async () =>
        {
            if (versions.Count == 0)
            {
                throw Invalid(new LocalizedMessage(c => CoreMessages.KvNoVersions.GetValue(c)));
            }

            (List<KvStoredVersion> destroyed, Context ctx, MetaKey key) = await UpdateVersionsAsync(
                principal, mount, path, versions, GatewayPermissions.Destroy, OpDestroy, DestroyVersion, cancellationToken, requireAllowDestroy: true).ConfigureAwait(false);
            if (destroyed.Count > 0)
            {
                DestroyPolicy policy = ctx.Ns.Options.DestroyPolicy;
                logger.LogKvDestroyPolicy(mount.Path, ctx.Path, policy.Mode, policy.Days, Timestamp(destroyed[0].MaterialDeletionDate));
                await RetireNowAsync(ctx, key, destroyed, cancellationToken).ConfigureAwait(false);
            }

            return true;
        });
    }

    /// <summary>
    /// Deletes a secret's metadata and all its versions (Vault <c>DELETE metadata/</c>). Requires the Destroy permission
    /// and a namespace that allows destruction. A later write creates a fresh secret (new generation).
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task DeleteMetadataAsync(GatewayPrincipal principal, KvMount mount, string path, CancellationToken cancellationToken)
        => RunAsync(OpDeleteMetadata, principal, mount, path, () => DeleteMetadataCoreAsync(principal, mount, path, cancellationToken));

    private async Task<bool> DeleteMetadataCoreAsync(GatewayPrincipal principal, KvMount mount, string path, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, path, GatewayPermissions.Destroy, OpDeleteMetadata, cancellationToken).ConfigureAwait(false);
        RequireAllowDestroy(ctx);
        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (KvContainer? container, ETag tag, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (container is null)
            {
                logger.LogKvSecretAbsent(OpDeleteMetadata, mount.Path, ctx.Path);
                return false; // Vault answers 204 for a missing secret
            }

            KvContainer deleted = container with
            {
                Revision = container.Revision + 1,
                MetadataDeleted = true,
                Updated = time.GetUtcNow(),
                Versions = [.. container.Versions.Select(v => DestroyVersion(ctx.Ns.Options.DestroyPolicy, v, time.GetUtcNow()))],
            };
            MetaKey key = ContainerKey(ctx, container.Generation);
            if (await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, deleted), tag, cancellationToken).ConfigureAwait(false) is not null)
            {
                logger.LogKvMetadataDeleting(mount.Path, ctx.Path, container.Generation, container.Versions.Count(v => !v.Destroyed), ctx.Ns.Options.DestroyPolicy.Mode);
                await RetireNowAsync(ctx, key, container.Versions.Where(v => !v.Destroyed), cancellationToken).ConfigureAwait(false);
                logger.LogKvMetadataDeleted(mount.Path, principal.Id);
                return true;
            }

            logger.LogKvCasRetry(OpDeleteMetadata, mount.Path, ctx.Path, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.KvTooManyConcurrentChanges.GetValue(c)));
    }

    /// <summary>Updates a secret's settings (Vault <c>POST metadata/</c>).</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="path">The secret path.</param>
    /// <param name="maxVersions">The new maximum number of versions, if given.</param>
    /// <param name="casRequired">The new check-and-set requirement, if given.</param>
    /// <param name="customMetadata">The new custom metadata, if given.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task UpdateMetadataAsync(
        GatewayPrincipal principal, KvMount mount, string path, int? maxVersions, bool? casRequired, IReadOnlyDictionary<string, string>? customMetadata, CancellationToken cancellationToken)
        => RunAsync(OpUpdateMetadata, principal, mount, path, () => UpdateMetadataCoreAsync(principal, mount, path, maxVersions, casRequired, customMetadata, cancellationToken));

    private async Task<bool> UpdateMetadataCoreAsync(
        GatewayPrincipal principal, KvMount mount, string path, int? maxVersions, bool? casRequired, IReadOnlyDictionary<string, string>? customMetadata, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, path, GatewayPermissions.ModifyAttributes, OpUpdateMetadata, cancellationToken).ConfigureAwait(false);
        if (maxVersions is < 0)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.KvParameterNegative.Filled(c, "max_versions")));
        }

        if (customMetadata is { Count: > 64 } || customMetadata?.Any(p => p.Key.Length > 128 || p.Value.Length > 512) == true)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.KvCustomMetadataTooLarge.Filled(c, "custom_metadata")));
        }

        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (KvContainer? container, ETag tag, int nextGeneration) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            DateTimeOffset now = time.GetUtcNow();
            KvContainer updated = (container ?? new KvContainer { Mount = mount.Path, Path = ctx.Path, Generation = nextGeneration, Created = now }) with
            {
                Revision = (container?.Revision ?? 0) + 1,
                Updated = now,
                MaxVersions = maxVersions ?? container?.MaxVersions ?? 0,
                CasRequired = casRequired ?? container?.CasRequired ?? false,
                CustomMetadata = customMetadata ?? container?.CustomMetadata,
            };
            MetaKey key = ContainerKey(ctx, updated.Generation);
            ETag? result = container is null
                ? await ctx.Ns.Metadata.TryInsertAsync(key, Document(ctx, key, updated), cancellationToken).ConfigureAwait(false)
                : await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, updated), tag, cancellationToken).ConfigureAwait(false);
            if (result is not null)
            {
                logger.LogKvMetadataUpdated(
                    mount.Path, ctx.Path, updated.MaxVersions, updated.CasRequired, updated.CustomMetadata?.Count ?? 0, container is null ? "created" : "updated");
                return true;
            }

            logger.LogKvCasRetry(OpUpdateMetadata, mount.Path, ctx.Path, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.KvTooManyConcurrentChanges.GetValue(c)));
    }

    /// <summary>
    /// Lists the direct children of a folder: secret names, and sub-folder names ending with "/". Ordered ordinally.
    /// Secrets whose metadata was deleted are not listed; soft-deleted secrets are (as in Vault).
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="folder">The folder path within the mount ("" for the root), without trailing slash.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The keys.</returns>
    public Task<IReadOnlyList<string>> ListAsync(GatewayPrincipal principal, KvMount mount, string folder, CancellationToken cancellationToken)
        => RunAsync(OpList, principal, mount, folder, () => ListCoreAsync(principal, mount, folder, cancellationToken));

    private async Task<IReadOnlyList<string>> ListCoreAsync(GatewayPrincipal principal, KvMount mount, string folder, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, folder, GatewayPermissions.Locate, OpList, cancellationToken, allowEmptyPath: true).ConfigureAwait(false);
        string prefix = ctx.Path.Length == 0 ? string.Empty : ctx.Path + "/";
        SortedSet<string> keys = new(StringComparer.Ordinal);
        Dictionary<string, string> filter = new(StringComparer.Ordinal) { ["kvanc." + FolderHash(ctx, ctx.Path)] = "1" };
        string? after = null;
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ctx.Ns.Metadata.QueryAsync(
                new MetaPartition(ctx.Ns.Id), new MetaFilter(MetadataLayout.KvPrefix, filter), new MetaPage(after, QueryPageSize), cancellationToken).ConfigureAwait(false))
            {
                count++;
                after = entry.Key.Key;
                KvContainer container = SignedDocuments.Verify<KvContainer>(ctx.Keys, entry.Key, entry.Document.Body);
                if (container.MetadataDeleted || !string.Equals(container.Mount, mount.Path, StringComparison.Ordinal)
                    || !container.Path.StartsWith(prefix, StringComparison.Ordinal))
                {
                    continue;
                }

                string rest = container.Path[prefix.Length..];
                int slash = rest.IndexOf('/', StringComparison.Ordinal);
                keys.Add(slash < 0 ? rest : rest[..(slash + 1)]);
            }

            if (count < QueryPageSize)
            {
                break;
            }
        }

        logger.LogKvListed(mount.Path, ctx.Path, keys.Count);
        return [.. keys];
    }

    /// <inheritdoc/>
    public void Dispose() => keyring.Dispose();

    private static string Timestamp(DateTimeOffset? value) => value?.ToString("O", CultureInfo.InvariantCulture) ?? "-";

    /// <summary>Runs an operation and logs a refusal (any <see cref="GatewayException"/>) with its reason.</summary>
    private async Task<T> RunAsync<T>(string operation, GatewayPrincipal principal, KvMount mount, string path, Func<Task<T>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch (GatewayException ex)
        {
            logger.LogKvOperationRefused(operation, principal?.Id, mount?.Path, path, ex.Error, ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Checks that a principal may read the settings of a mount (Vault's <c>{mount}/config</c>): it needs the
    /// <see cref="GatewayPermissions.ReadMetadata"/> permission and the mount's namespace, as for a secret's metadata.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <exception cref="GatewayException">The principal may not read the mount's settings (<see cref="GatewayError.PermissionDenied"/>).</exception>
    public void AuthorizeMountConfig(GatewayPrincipal principal, KvMount mount)
    {
        try
        {
            Authorize(principal, mount, GatewayPermissions.ReadMetadata, OpReadConfig);
        }
        catch (GatewayException ex)
        {
            logger.LogKvOperationRefused(OpReadConfig, principal?.Id, mount?.Path, string.Empty, ex.Error, ex.Message);
            throw;
        }
    }

    /// <summary>Validates and normalizes a KV path: segments separated by '/', no empty, '.' or '..' segments, no control characters.</summary>
    /// <param name="path">The path.</param>
    /// <param name="allowEmpty">Whether the empty path (mount root) is allowed.</param>
    /// <returns>The normalized path.</returns>
    public static string NormalizePath(string path, bool allowEmpty = false)
    {
        ArgumentNullException.ThrowIfNull(path);
        string trimmed = path.Trim('/');
        if (trimmed.Length == 0)
        {
            return allowEmpty ? string.Empty : throw Invalid(new LocalizedMessage(c => CoreMessages.KvPathEmpty.GetValue(c)));
        }

        if (trimmed.Length > 1024)
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.KvPathTooLong.GetValue(c)));
        }

        foreach (string segment in trimmed.Split('/'))
        {
            if (segment.Length == 0 || segment is "." or "..")
            {
                throw Invalid(new LocalizedMessage(c => CoreMessages.KvPathRelativeSegment.GetValue(c)));
            }
        }

        if (trimmed.Any(char.IsControl))
        {
            throw Invalid(new LocalizedMessage(c => CoreMessages.KvPathControlCharacters.GetValue(c)));
        }

        return trimmed;
    }

    private static GatewayException Invalid(string message) => new(GatewayError.InvalidRequest, message);

    private static GatewayException Invalid(LocalizedMessage message) => new(GatewayError.InvalidRequest, message);

    private static KvVersionMetadata Meta(KvStoredVersion v) => new(v.Version, v.Created, v.DeletionTime, v.Destroyed);

    private static MetaKey ContainerKey(Context ctx, int generation) => MetadataLayout.KvContainerKey(ctx.Ns.Id, ctx.PathHash, generation);

    private static string FolderHash(Context ctx, string folder) => MetadataLayout.KvFolderHash(ctx.Keys, ctx.Mount.Path, folder);

    private void CheckWriteAllowed(Context ctx, KvContainer? container, int? cas, bool casFromClient)
    {
        KvMount mount = ctx.Mount;
        int current = container?.CurrentVersion ?? 0;
        bool casRequired = mount.CasRequired || container?.CasRequired == true;
        if (casRequired && (cas is null || !casFromClient))
        {
            logger.LogKvCasMissing(mount.Path, ctx.Path, mount.CasRequired, container?.CasRequired == true);
            throw Invalid("check-and-set parameter required for this call"); // fixed text: Vault-compatible error that clients match on
        }

        if (cas is not null && cas.Value != current)
        {
            logger.LogKvCasMismatch(mount.Path, ctx.Path, cas.Value, current);
            throw Invalid("check-and-set parameter did not match the current version"); // fixed text: Vault-compatible error that clients match on
        }

        if (mount.WritePolicy == KvWritePolicy.WriteOnce && container is not null && current >= 1
            && container.Versions.FirstOrDefault(v => v.Version == current) is { Destroyed: false })
        {
            // The secret already has a live (possibly soft-deleted) latest version. Database keys must never change.
            logger.LogKvWriteOnceRefused(mount.Path, ctx.Path, current);
            throw Invalid("check-and-set parameter did not match the current version"); // fixed text: Vault-compatible error that clients match on
        }

        if (cas is not null)
        {
            logger.LogKvCasAccepted(mount.Path, ctx.Path, cas.Value);
        }
    }

    // Drops the oldest versions beyond max_versions. They leave the secret at once; versions whose material still needs
    // retiring move to Trimmed, destroyed under the namespace's destroy policy. Returns the newly trimmed versions.
    private static (KvContainer Container, List<KvStoredVersion> Trimmed) Trim(KvContainer container, KvMount mount, DestroyPolicy policy, DateTimeOffset now)
    {
        int max = DefaultMaxVersions;
        if (container.MaxVersions > 0)
        {
            max = container.MaxVersions;
        }
        else if (mount.MaxVersions > 0)
        {
            max = mount.MaxVersions;
        }

        if (container.Versions.Count <= max)
        {
            return (container, []);
        }

        List<KvStoredVersion> trimmed = [.. container.Versions.Take(container.Versions.Count - max).Select(v => DestroyVersion(policy, v, now))];
        List<KvStoredVersion> retiring = [.. container.Trimmed, .. trimmed.Where(v => v.RetirementPending)];

        // Bound the document: beyond MaxTrimmedPending versions still in their grace period, the oldest ones are due now
        // and handed to the backend with its recovery window, so frequent writes cannot grow the container without limit.
        for (int i = 0; i < retiring.Count - MaxTrimmedPending; i++)
        {
            if (retiring[i].MaterialDeletionDate is { } due && due > now)
            {
                retiring[i] = retiring[i] with { MaterialDeletionDate = now };
            }
        }

        return (container with { Versions = [.. container.Versions.Skip(container.Versions.Count - max)], Trimmed = retiring }, trimmed);
    }

    private static MetaDocument Document(Context ctx, MetaKey key, KvContainer container) => MetadataLayout.KvDocument(ctx.Keys, key, container);

    private static void RequireAllowDestroy(Context ctx)
    {
        if (!ctx.Ns.Options.AllowDestroy)
        {
            throw new GatewayException(GatewayError.PermissionDenied, new LocalizedMessage(c => CoreMessages.KvDestructionDisabled.GetValue(c)));
        }
    }

    private static byte[] MaterialMac(NamespaceKeys keys, string uid, ReadOnlySpan<byte> data) => MetadataLayout.MaterialMac(keys, uid, data);

    private async Task<(List<KvStoredVersion> Changed, Context Ctx, MetaKey Key)> UpdateVersionsAsync(
        GatewayPrincipal principal,
        KvMount mount,
        string path,
        IReadOnlyCollection<int> versions,
        GatewayPermissions permission,
        string operation,
        Func<DestroyPolicy, KvStoredVersion, DateTimeOffset, KvStoredVersion> change,
        CancellationToken cancellationToken,
        bool requireAllowDestroy = false)
    {
        ArgumentNullException.ThrowIfNull(versions);
        Context ctx = await OpenAsync(principal, mount, path, permission, operation, cancellationToken).ConfigureAwait(false);
        if (requireAllowDestroy)
        {
            RequireAllowDestroy(ctx);
        }

        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (KvContainer? container, ETag tag, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (container is null || container.CurrentVersion == 0)
            {
                logger.LogKvSecretAbsent(operation, mount.Path, ctx.Path);
                return ([], ctx, default);
            }

            HashSet<int> wanted = versions.Count == 0 ? [container.CurrentVersion] : [.. versions];
            DateTimeOffset now = time.GetUtcNow();
            List<KvStoredVersion> changed = [];
            List<KvStoredVersion> all = [];
            foreach (KvStoredVersion v in container.Versions)
            {
                KvStoredVersion next = wanted.Contains(v.Version) ? change(ctx.Ns.Options.DestroyPolicy, v, now) : v;
                if (!ReferenceEquals(next, v) && next != v)
                {
                    changed.Add(next);
                }

                all.Add(next);
            }

            MetaKey key = ContainerKey(ctx, container.Generation);
            if (changed.Count == 0)
            {
                logger.LogKvVersionsUnchanged(operation, mount.Path, ctx.Path);
                return ([], ctx, key);
            }

            KvContainer updated = container with { Revision = container.Revision + 1, Updated = now, Versions = all };
            if (await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, updated), tag, cancellationToken).ConfigureAwait(false) is not null)
            {
                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.LogKvVersionsChanged(
                        operation, mount.Path, ctx.Path, string.Join(",", changed.Select(v => v.Version.ToString(CultureInfo.InvariantCulture))), updated.Revision);
                }

                return (changed, ctx, key);
            }

            logger.LogKvCasRetry(operation, mount.Path, ctx.Path, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.KvTooManyConcurrentChanges.GetValue(c)));
    }

    private void Authorize(GatewayPrincipal principal, KvMount mount, GatewayPermissions permission, string operation)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(mount);
        if ((principal.Permissions & permission) != permission)
        {
            logger.LogKvPermissionMissing(operation, principal.Id, (permission & ~principal.Permissions).ToString(), principal.Permissions.ToString());
        }

        principal.Demand(permission);
        if (principal.Namespace != mount.Namespace)
        {
            logger.LogKvNamespaceMismatch(operation, principal.Id, principal.Namespace.Value, mount.Path, mount.Namespace.Value);
            throw new GatewayException(GatewayError.PermissionDenied, "permission denied"); // fixed text: Vault-compatible error that clients match on
        }
    }

    private async Task<Context> OpenAsync(
        GatewayPrincipal principal, KvMount mount, string path, GatewayPermissions permission, string operation, CancellationToken ct, bool allowEmptyPath = false)
    {
        Authorize(principal, mount, permission, operation);
        string normalized = NormalizePath(path, allowEmptyPath);
        GatewayNamespace ns = registry.GetNamespace(mount.Namespace);
        logger.LogKvOperationStarted(operation, principal.Id, mount.Path, ns.Id.Value, normalized, ns.Protector.Capabilities.ProviderName, ns.Material.Capabilities.ProviderName);
        NamespaceKeys keys = await keyring.GetAsync(ns, ct).ConfigureAwait(false);
        return new Context(ns, keys, mount, normalized, MetadataLayout.KvPathHash(keys, mount.Path, normalized));
    }

    private async Task<(KvContainer? Container, ETag Tag, int NextGeneration)> LoadLiveAsync(Context ctx, CancellationToken ct)
    {
        KvContainer? live = null;
        ETag liveTag = default;
        int g = 1;
        for (; g <= MaxGenerations; g++)
        {
            MetaKey key = ContainerKey(ctx, g);
            MetaEntry? entry = await ctx.Ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
            if (entry is null)
            {
                break;
            }

            KvContainer container = SignedDocuments.Verify<KvContainer>(ctx.Keys, key, entry.Document.Body);
            if (!string.Equals(container.Path, ctx.Path, StringComparison.Ordinal) || container.Generation != g)
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.KvMetadataKeyMismatch.GetValue(c)));
            }

            if (container.MetadataDeleted)
            {
                live = null;
                liveTag = default;
            }
            else
            {
                live = container;
                liveTag = entry.ETag;
            }
        }

        if (live is null)
        {
            logger.LogKvContainerAbsent(ctx.Mount.Path, ctx.Path, g - 1);
        }
        else
        {
            logger.LogKvContainerLoaded(ctx.Mount.Path, ctx.Path, live.Generation, live.CurrentVersion, live.Versions.Count);
        }

        return (live, liveTag, g);
    }

    private async Task<KvStoredVersion> StoreVersionAsync(Context ctx, int version, ReadOnlyMemory<byte> data, DateTimeOffset now, CancellationToken ct)
    {
        ObjectId uid = ObjectId.New();
        MaterialRecordId recordId = MaterialRecordId.New();
        EnvelopeHeader header = new(ctx.Ns.Id.Value, uid.Value, recordId.Value, ManagedObjectKind.KvSecretVersion, string.Empty, data.Length);
        SealedDescriptor descriptor = new() { Created = now, InitialState = ObjectState.Active, KvMount = ctx.Mount.Path, KvPath = ctx.Path, KvVersion = version };
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(header, descriptor, data, ctx.Ns.Protector, logger, ct).ConfigureAwait(false);
        if (record.Payload.Length > ctx.Ns.Material.Capabilities.MaxRecordSize)
        {
            throw new GatewayException(GatewayError.TooLarge, new LocalizedMessage(c => CoreMessages.KvSecretTooLarge.GetValue(c)));
        }

        await ctx.Ns.Material.PutAsync(new MaterialPartition(ctx.Ns.Id), recordId, record, ct).ConfigureAwait(false);
        return new KvStoredVersion
        {
            Version = version,
            Uid = uid.Value,
            RecordId = recordId.Value,
            MaterialMac = Convert.ToBase64String(MaterialMac(ctx.Keys, uid.Value, data.Span)),
            Length = data.Length,
            Created = now,
        };
    }

    private async Task<KeyMaterial> ReadMaterialAsync(Context ctx, KvContainer container, KvStoredVersion stored, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(stored.RecordId, out MaterialRecordId recordId))
        {
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.KvMetadataInconsistent.GetValue(c)));
        }

        // The cached copy is checked against the (freshly read) metadata's MAC like a decrypted one.
        if (plaintextCache?.TryGet(ctx.Ns.Id, recordId.Value) is { } cached)
        {
            if (CryptographicOperations.FixedTimeEquals(MaterialMac(ctx.Keys, stored.Uid, cached.Span), Convert.FromBase64String(stored.MaterialMac)))
            {
                logger.LogKvPlaintextCacheHit(ctx.Mount.Path, ctx.Path, stored.Version);
                return cached;
            }

            cached.Dispose();
            plaintextCache.Remove(ctx.Ns.Id, recordId.Value);
            logger.LogKvPlaintextCacheStale(ctx.Mount.Path, ctx.Path, stored.Version);
        }

        if (plaintextCache is not null)
        {
            logger.LogKvPlaintextCacheMiss(ctx.Mount.Path, ctx.Path, stored.Version, recordId.Value);
        }

        long cacheGeneration = plaintextCache?.Generation ?? 0;
        ProtectedRecord record = await ctx.Ns.Material.GetAsync(new MaterialPartition(ctx.Ns.Id), recordId, ct).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.KvMaterialMissing.GetValue(c)));
        EnvelopeHeader expected = new(ctx.Ns.Id.Value, stored.Uid, stored.RecordId, ManagedObjectKind.KvSecretVersion, string.Empty, stored.Length);
        (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected, ctx.Ns.Protector, logger, ct).ConfigureAwait(false);
        if (!CryptographicOperations.FixedTimeEquals(MaterialMac(ctx.Keys, stored.Uid, material.Span), Convert.FromBase64String(stored.MaterialMac))
            || descriptor.KvVersion != stored.Version || !string.Equals(descriptor.KvPath, container.Path, StringComparison.Ordinal))
        {
            material.Dispose();
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.KvVersionIntegrityFailed.GetValue(c)));
        }

        plaintextCache?.Put(ctx.Ns.Id, recordId.Value, material.Span, cacheGeneration);
        return material;
    }

    // Destroys a version: its data is refused at once; its material is deleted when the namespace's destroy policy says.
    private static KvStoredVersion DestroyVersion(DestroyPolicy policy, KvStoredVersion v, DateTimeOffset now)
    {
        if (v.Destroyed)
        {
            return v;
        }

        DateTimeOffset due = policy.Mode == DestroyMode.Grace ? now.AddDays(policy.Days) : now;
        return v with { Destroyed = true, MaterialDeletionDate = due };
    }

    // Retires just-destroyed versions at once: zero cached plaintext, then tag (and, if due, delete) the material.
    // Whatever fails here stays pending in the container and is retried by RetireDestroyedMaterialAsync.
    private async Task RetireNowAsync(Context ctx, MetaKey key, IEnumerable<KvStoredVersion> destroyed, CancellationToken ct)
    {
        foreach (KvStoredVersion v in destroyed)
        {
            if (MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId id))
            {
                plaintextCache?.Remove(ctx.Ns.Id, id.Value); // zero a cached copy now rather than at expiry
            }
        }

        try
        {
            MetaEntry? entry = await ctx.Ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
            if (entry is not null)
            {
                KvContainer container = SignedDocuments.Verify<KvContainer>(ctx.Keys, entry.Key, entry.Document.Body);
                await AdvanceRetirementAsync(ctx.Ns, ctx.Keys, key, container, entry.ETag, ct).ConfigureAwait(false);
            }
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogKvRetireFailed(ctx.Mount.Path, ex.GetType().Name); // the destroy is committed; the reconciler retries the rest
        }
    }

    /// <summary>
    /// Tags the material of destroyed KV versions as destroyed and requests backend deletion when the namespace's destroy
    /// policy says so, including versions whose retirement failed earlier. First it settles the material records that
    /// failed writes of this instance left behind. Idempotent; safe to run from several instances.
    /// </summary>
    /// <param name="namespaceId">The namespace.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The number of versions whose material state advanced.</returns>
    public async Task<int> RetireDestroyedMaterialAsync(NamespaceId namespaceId, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = registry.GetNamespace(namespaceId);
        NamespaceKeys keys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        await SettleLeftoversAsync(ns, keys).ConfigureAwait(false);
        Dictionary<string, string> filter = new(StringComparer.Ordinal) { ["kvretire"] = "1" };
        List<MetaEntry> pending = [];
        string? after = null;
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ns.Metadata.QueryAsync(
                new MetaPartition(ns.Id), new MetaFilter(MetadataLayout.KvPrefix, filter), new MetaPage(after, QueryPageSize), cancellationToken).ConfigureAwait(false))
            {
                count++;
                after = entry.Key.Key;
                pending.Add(entry);
            }

            if (count < QueryPageSize)
            {
                break;
            }
        }

        int advanced = 0;
        foreach (MetaEntry entry in pending)
        {
            KvContainer container;
            try
            {
                container = SignedDocuments.Verify<KvContainer>(keys, entry.Key, entry.Document.Body);
            }
            catch (GatewayException ex) when (ex.Error == GatewayError.IntegrityFailure)
            {
                // One corrupt document must not stop the retirement of the others.
                logger.LogObjectReconcileSkippedInvalid(entry.Key.Key, ns.Id.Value);
                continue;
            }

            advanced += await AdvanceRetirementAsync(ns, keys, entry.Key, container, entry.ETag, cancellationToken).ConfigureAwait(false);
        }

        logger.LogKvRetirementPass(ns.Id.Value, pending.Count, advanced);
        return advanced;
    }

    // Moves the material of each destroyed version one step further: tag it, then (when due) request deletion. Returns
    // the number of versions that advanced and were saved; a lost compare-and-swap leaves them for the next run.
    private async Task<int> AdvanceRetirementAsync(GatewayNamespace ns, NamespaceKeys keys, MetaKey key, KvContainer container, ETag tag, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        DestroyPolicy policy = ns.Options.DestroyPolicy;
        MaterialPartition partition = new(ns.Id);
        int advanced = 0;
        List<KvStoredVersion> versions = new(container.Versions.Count);
        foreach (KvStoredVersion v in container.Versions)
        {
            KvStoredVersion next = await AdvanceIfPendingAsync(v).ConfigureAwait(false);
            versions.Add(next);
        }

        // Trimmed versions leave the container once their deletion has been requested.
        List<KvStoredVersion> trimmed = new(container.Trimmed.Count);
        foreach (KvStoredVersion v in container.Trimmed)
        {
            KvStoredVersion next = await AdvanceIfPendingAsync(v).ConfigureAwait(false);
            if (next.RetirementPending)
            {
                trimmed.Add(next);
            }
        }

        if (advanced == 0)
        {
            return 0;
        }

        KvContainer updated = container with { Revision = container.Revision + 1, Versions = versions, Trimmed = trimmed };
        bool saved = await ns.Metadata.TryReplaceAsync(key, MetadataLayout.KvDocument(keys, key, updated), tag, ct).ConfigureAwait(false) is not null;
        logger.LogKvRetirementSaved(container.Mount, advanced, saved ? "saved" : "lost-race");
        return saved ? advanced : 0;

        async Task<KvStoredVersion> AdvanceIfPendingAsync(KvStoredVersion v)
        {
            KvStoredVersion next = v;
            if (v.RetirementPending)
            {
                try
                {
                    next = await AdvanceVersionAsync(ns, container.Mount, partition, policy, v, now, ct).ConfigureAwait(false);
                }
                catch (StorageUnavailableException ex)
                {
                    logger.LogKvRetireFailed(container.Mount, ex.GetType().Name);
                }
                catch (StorageConflictException ex)
                {
                    // Refused by the backend while the record still exists: retried on the next pass.
                    logger.LogKvRetireFailed(container.Mount, ex.Reason.ToString());
                }
            }

            if (next != v)
            {
                advanced++;
            }

            return next;
        }
    }

    private async Task<KvStoredVersion> AdvanceVersionAsync(
        GatewayNamespace ns, string mount, MaterialPartition partition, DestroyPolicy policy, KvStoredVersion v, DateTimeOffset now, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId id))
        {
            return v with { MaterialDestroyTagged = true, MaterialDeletionRequested = true }; // no record to retire
        }

        KvStoredVersion next = v;
        try
        {
            if (!next.MaterialDestroyTagged)
            {
                await ns.Material.MarkDestroyedAsync(partition, id, ct).ConfigureAwait(false);
                next = next with { MaterialDestroyTagged = true };
                logger.LogKvMaterialTagged(mount, v.Version, id.Value);
            }

            if ((next.MaterialDeletionDate ?? now) <= now)
            {
                DeletionMode mode = policy.Mode == DestroyMode.Purge ? DeletionMode.Purge : DeletionMode.Window(policy.BackendRecoveryDays);
                await ns.Material.ScheduleDeletionAsync(partition, id, mode, ct).ConfigureAwait(false);
                next = next with { MaterialDeletionRequested = true };
                logger.LogKvMaterialDeletionRequested(mount, v.Version, id.Value, mode.Kind, mode.WindowDays);
            }
            else
            {
                logger.LogKvMaterialDeletionNotDue(mount, v.Version, id.Value, Timestamp(next.MaterialDeletionDate));
            }
        }
        catch (StorageConflictException ex) when (ex.Reason != StorageConflictReason.Refused)
        {
            next = next with { MaterialDestroyTagged = true, MaterialDeletionRequested = true }; // already gone
            logger.LogKvMaterialAlreadyGone(mount, v.Version, id.Value);
        }

        return next;
    }

    // The write of the container failed with an error rather than a lost compare-and-swap, so it may or may not have
    // taken effect, and may even take effect later (a COMMIT that reached the database before the connection broke). The
    // fence (see LeftoverFence) settles that: a record the container references is a committed version and is kept; a
    // record it does not reference is purged only after the fence made sure that the failed write can no longer take
    // effect. For a new secret, a container that is still missing is inserted by the fence, so the version exists after
    // all. When the fence fails, nobody knows: the record is kept and left to the reconciler, which tries again later.
    private async Task DiscardAfterFailedWriteAsync(
        Context ctx, MetaKey key, KvContainer intended, MetaDocument? insert, KvStoredVersion stored, Exception error)
    {
        RecordFate fate = await LeftoverFence.ResolveAsync(
            ctx.Ns.Metadata, key, insert, insertReferences: true, e => References(ctx.Keys, e, stored.RecordId), logger, Engine, ctx.Mount.Path, stored.RecordId)
            .ConfigureAwait(false);
        logger.LogKvContainerWriteFailed(ctx.Mount.Path, error.GetType().Name, stored.RecordId, stored.Version, Outcome(fate));
        if (fate == RecordFate.Unreferenced)
        {
            await DiscardAsync(ctx.Ns, ctx.Mount.Path, key, stored.RecordId, "write-failed").ConfigureAwait(false);
        }
        else if (fate == RecordFate.Unknown)
        {
            // Should the container still be missing when the reconciler looks, it closes the generation (as a deletion of
            // the metadata does), so that the failed insert cannot take effect any more.
            KvContainer closed = intended with { Revision = 1, MetadataDeleted = true, CurrentVersion = 0, Versions = [], Trimmed = [] };
            Queue(new Leftover(ctx.Ns.Id, ctx.Mount.Path, key, stored.RecordId, Document(ctx, key, closed), Fenced: false), "unknown");
        }
    }

    private static string Outcome(RecordFate fate) => fate switch
    {
        RecordFate.Referenced => "referenced",
        RecordFate.Committed => "committed",
        RecordFate.Unreferenced => "unreferenced",
        _ => "unknown",
    };

    // A version that a later write trimmed is still referenced: its material follows the destroy policy.
    private static bool References(NamespaceKeys keys, MetaEntry entry, string recordId)
    {
        KvContainer container = SignedDocuments.Verify<KvContainer>(keys, entry.Key, entry.Document.Body);
        return container.Versions.Concat(container.Trimmed).Any(v => string.Equals(v.RecordId, recordId, StringComparison.Ordinal));
    }

    // Discards a record that no container references and that no write can reference any more. When it cannot be purged
    // now, it is tagged as destroyed (so that a metadata rebuild skips it) and left to the reconciler.
    private async Task DiscardAsync(GatewayNamespace ns, string mount, MetaKey key, string recordId, string reason)
    {
        if (!await TryPurgeAsync(ns, mount, recordId, reason).ConfigureAwait(false))
        {
            Queue(new Leftover(ns.Id, mount, key, recordId, Closed: null, Fenced: true), "purge-failed");
        }
    }

    // Purges an unreferenced record, never with the caller's token: a cancelled request must not leave it behind. When the
    // purge fails, tags it as destroyed, as a Destroy does. Returns whether the record is gone.
    private async Task<bool> TryPurgeAsync(GatewayNamespace ns, string mount, string recordId, string reason)
    {
        if (!MaterialRecordId.TryParse(recordId, out MaterialRecordId id))
        {
            return true;
        }

        plaintextCache?.Remove(ns.Id, id.Value);
        MaterialPartition partition = new(ns.Id);
        try
        {
            await ns.Material.ScheduleDeletionAsync(partition, id, DeletionMode.Purge, CancellationToken.None).ConfigureAwait(false);
            logger.LogKvRecordDiscarded(mount, id.Value, reason);
            return true;
        }
        catch (StorageConflictException ex) when (ex.Reason != StorageConflictReason.Refused)
        {
            logger.LogKvRecordDiscarded(mount, id.Value, reason); // already gone
            return true;
        }
        catch (Exception ex) when (ex is StorageConflictException or StorageUnavailableException or TimeoutException or OperationCanceledException)
        {
            logger.LogKvRetireFailed(mount, ex.GetType().Name);
        }

        try
        {
            await ns.Material.MarkDestroyedAsync(partition, id, CancellationToken.None).ConfigureAwait(false);
            logger.LogLeftoverTagged(Engine, mount, id.Value);
        }
        catch (Exception ex) when (ex is StorageConflictException or StorageUnavailableException or TimeoutException or OperationCanceledException)
        {
            logger.LogLeftoverTagFailed(Engine, mount, id.Value, ex.GetType().Name);
        }

        return false;
    }

    private void Queue(Leftover leftover, string reason)
    {
        if (leftovers.TryAdd(leftover))
        {
            logger.LogLeftoverQueued(Engine, leftover.Mount, leftover.RecordId, reason, leftovers.Count);
        }
        else
        {
            logger.LogLeftoverQueueFull(Engine, leftover.Mount, leftovers.Capacity, leftover.RecordId);
        }
    }

    // Settles the records that a failed write or a failed purge left behind in this namespace (see Queue): fences and
    // purges them, or keeps them for the next run. The reconciler calls it through RetireDestroyedMaterialAsync, so a
    // record is settled one reconciler interval after the failure at the latest, once the stores work again.
    private async Task SettleLeftoversAsync(GatewayNamespace ns, NamespaceKeys keys)
    {
        List<Leftover> pending = leftovers.TakeAll(ns.Id);
        if (pending.Count == 0)
        {
            return;
        }

        int settled = 0;
        int next = 0;
        try
        {
            for (; next < pending.Count; next++)
            {
                Leftover leftover = pending[next];
                bool fenced = leftover.Fenced;
                if (!fenced)
                {
                    RecordFate fate = await LeftoverFence.ResolveAsync(
                        ns.Metadata, leftover.Key, leftover.Closed, insertReferences: false, e => References(keys, e, leftover.RecordId), logger, Engine, leftover.Mount, leftover.RecordId)
                        .ConfigureAwait(false);
                    if (fate is RecordFate.Referenced or RecordFate.Committed)
                    {
                        logger.LogLeftoverResolved(Engine, leftover.Mount, leftover.RecordId, "referenced");
                        settled++;
                        continue;
                    }

                    fenced = fate == RecordFate.Unreferenced;
                }

                if (fenced && await TryPurgeAsync(ns, leftover.Mount, leftover.RecordId, "reconciler").ConfigureAwait(false))
                {
                    logger.LogLeftoverResolved(Engine, leftover.Mount, leftover.RecordId, "purged");
                    settled++;
                    continue;
                }

                logger.LogLeftoverResolved(Engine, leftover.Mount, leftover.RecordId, "kept");
                if (!leftovers.TryAdd(leftover with { Fenced = fenced }))
                {
                    logger.LogLeftoverQueueFull(Engine, leftover.Mount, leftovers.Capacity, leftover.RecordId);
                }
            }
        }
        finally
        {
            // An unexpected error stopped the run: the record being checked and those not yet checked wait for the
            // next run instead of being forgotten. The caller reports the error.
            for (int i = next; i < pending.Count; i++)
            {
                Leftover leftover = pending[i];
                if (leftovers.TryRestore(leftover))
                {
                    logger.LogLeftoverResolved(Engine, leftover.Mount, leftover.RecordId, "kept");
                }
                else
                {
                    logger.LogLeftoverQueueFull(Engine, leftover.Mount, leftovers.Capacity, leftover.RecordId);
                }
            }
        }

        logger.LogLeftoverPass(Engine, ns.Id.Value, pending.Count, settled);
    }

    private sealed record Context(GatewayNamespace Ns, NamespaceKeys Keys, KvMount Mount, string Path, string PathHash);
}
