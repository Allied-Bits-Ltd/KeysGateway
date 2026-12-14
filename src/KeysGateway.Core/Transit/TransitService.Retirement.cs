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

/// <content>Key deletion and the retirement of destroyed key versions' material.</content>
public sealed partial class TransitService
{
    private const string OpDelete = "delete";

    /// <summary>
    /// Deletes a key (Vault <c>DELETE keys/&lt;name&gt;</c>): ends its generation and destroys every version under the
    /// namespace's destroy policy. Requires the Destroy permission, a namespace that allows destruction, and a key whose
    /// <c>deletion_allowed</c> is set. Creating the name again starts a new, unrelated key.
    /// </summary>
    /// <param name="principal">The principal.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="name">The key name.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public Task DeleteKeyAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
        => RunAsync(OpDelete, principal, mount, name, () => DeleteCoreAsync(principal, mount, name, cancellationToken));

    private async Task<bool> DeleteCoreAsync(GatewayPrincipal principal, TransitMount mount, string name, CancellationToken cancellationToken)
    {
        Context ctx = await OpenAsync(principal, mount, name, GatewayPermissions.Destroy, OpDelete, cancellationToken).ConfigureAwait(false);
        if (!ctx.Ns.Options.AllowDestroy)
        {
            logger.LogTransitDeleteRefused(mount.Path, ctx.Name, "destruction-disabled");
            throw new GatewayException(GatewayError.PermissionDenied, new LocalizedMessage(c => CoreMessages.DestructionNotAllowed.GetValue(c)));
        }

        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (TransitKeyDocument? document, ETag tag, _) = await LoadLiveAsync(ctx, cancellationToken).ConfigureAwait(false);
            if (document is null)
            {
                logger.LogTransitKeyNotFound(OpDelete, mount.Path, ctx.Name);
                throw new GatewayException(GatewayError.InvalidRequest, "error deleting policy " + ctx.Name + ": could not delete key; not found"); // fixed text: Vault-compatible error that clients match on
            }

            if (!document.DeletionAllowed)
            {
                logger.LogTransitDeleteRefused(mount.Path, ctx.Name, "deletion-not-allowed");
                throw new GatewayException(GatewayError.InvalidRequest, "error deleting policy " + ctx.Name + ": deletion is not allowed for this key"); // fixed text: Vault-compatible error that clients match on
            }

            DateTimeOffset now = time.GetUtcNow();
            DestroyPolicy policy = ctx.Ns.Options.DestroyPolicy;
            TransitKeyDocument deleted = document with
            {
                Revision = document.Revision + 1,
                Deleted = true,
                Updated = now,
                Versions = [.. document.Versions.Select(v => DestroyVersion(policy, v, now))],
            };
            MetaKey key = DocumentKey(ctx, document.Generation);
            if (await ctx.Ns.Metadata.TryReplaceAsync(key, Document(ctx, key, deleted), tag, cancellationToken).ConfigureAwait(false) is not null)
            {
                logger.LogTransitKeyDeleted(ctx.Name, mount.Path, principal.Id, document.Generation, document.Versions.Count(v => !v.Destroyed), policy.Mode);
                await RetireNowAsync(ctx, key, document.Versions.Where(v => !v.Destroyed), cancellationToken).ConfigureAwait(false);
                return true;
            }

            logger.LogTransitCasRetry(OpDelete, mount.Path, ctx.Name, attempt + 1);
        }

        throw TooManyConcurrentChanges();
    }

    // Destroys a version: it is refused at once; its material is deleted when the namespace's destroy policy says.
    private static TransitStoredVersion DestroyVersion(DestroyPolicy policy, TransitStoredVersion v, DateTimeOffset now)
    {
        if (v.Destroyed)
        {
            return v;
        }

        DateTimeOffset due = policy.Mode == DestroyMode.Grace ? now.AddDays(policy.Days) : now;
        return v with { Destroyed = true, MaterialDeletionDate = due };
    }

    // Retires just-destroyed versions at once: zero cached copies, then tag (and, if due, delete) the material.
    // Whatever fails here stays pending in the document and is retried by RetireDestroyedMaterialAsync.
    private async Task RetireNowAsync(Context ctx, MetaKey key, IEnumerable<TransitStoredVersion> destroyed, CancellationToken ct)
    {
        foreach (TransitStoredVersion v in destroyed)
        {
            if (MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId id))
            {
                cache?.Remove(ctx.Ns.Id, id.Value); // zero a cached copy now rather than at expiry
            }
        }

        try
        {
            MetaEntry? entry = await ctx.Ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
            if (entry is not null)
            {
                TransitKeyDocument document = SignedDocuments.Verify<TransitKeyDocument>(ctx.Keys, entry.Key, entry.Document.Body);
                await AdvanceRetirementAsync(ctx.Ns, ctx.Keys, key, document, entry.ETag, ct).ConfigureAwait(false);
            }
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogTransitRetireFailed(ctx.Mount.Path, ex.GetType().Name); // the delete is committed; the reconciler retries the rest
        }
    }

    /// <summary>
    /// Tags the material of destroyed Transit key versions as destroyed and requests backend deletion when the
    /// namespace's destroy policy says so, including versions whose retirement failed earlier. First it settles the
    /// material records that failed writes of this instance left behind. Idempotent; safe to run from several instances.
    /// </summary>
    /// <param name="namespaceId">The namespace.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The number of versions whose material state advanced.</returns>
    public async Task<int> RetireDestroyedMaterialAsync(NamespaceId namespaceId, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = registry.GetNamespace(namespaceId);
        NamespaceKeys keys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        await SettleLeftoversAsync(ns, keys).ConfigureAwait(false);
        Dictionary<string, string> filter = new(StringComparer.Ordinal) { ["tkretire"] = "1" };
        List<MetaEntry> pending = [];
        string? after = null;
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ns.Metadata.QueryAsync(
                new MetaPartition(ns.Id), new MetaFilter(MetadataLayout.TransitPrefix, filter), new MetaPage(after, QueryPageSize), cancellationToken).ConfigureAwait(false))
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
        int lostRaces = 0;
        foreach (MetaEntry entry in pending)
        {
            TransitKeyDocument document = SignedDocuments.Verify<TransitKeyDocument>(keys, entry.Key, entry.Document.Body);
            int? saved = await AdvanceRetirementAsync(ns, keys, entry.Key, document, entry.ETag, cancellationToken).ConfigureAwait(false);
            if (saved is int n)
            {
                advanced += n;
            }
            else
            {
                lostRaces++;
            }
        }

        logger.LogTransitRetirementPass(ns.Id.Value, pending.Count, advanced, lostRaces);
        return advanced;
    }

    // Moves the material of each destroyed version one step further: tag it, then (when due) request deletion. Returns
    // the number of versions that advanced and were saved, or null when the save lost a compare-and-swap; the versions
    // are then left for the next run.
    private async Task<int?> AdvanceRetirementAsync(GatewayNamespace ns, NamespaceKeys keys, MetaKey key, TransitKeyDocument document, ETag tag, CancellationToken ct)
    {
        DateTimeOffset now = time.GetUtcNow();
        DestroyPolicy policy = ns.Options.DestroyPolicy;
        MaterialPartition partition = new(ns.Id);
        int advanced = 0;
        List<TransitStoredVersion> versions = new(document.Versions.Count);
        foreach (TransitStoredVersion v in document.Versions)
        {
            TransitStoredVersion next = v;
            if (v.RetirementPending)
            {
                try
                {
                    next = await AdvanceVersionAsync(ns, document, partition, policy, v, now, ct).ConfigureAwait(false);
                }
                catch (StorageUnavailableException ex)
                {
                    logger.LogTransitRetireFailed(document.Mount, ex.GetType().Name);
                }
            }

            if (next != v)
            {
                advanced++;
            }

            versions.Add(next);
        }

        if (advanced == 0)
        {
            return 0;
        }

        TransitKeyDocument updated = document with { Revision = document.Revision + 1, Versions = versions };
        bool saved = await ns.Metadata.TryReplaceAsync(key, MetadataLayout.TransitDocument(keys, key, updated), tag, ct).ConfigureAwait(false) is not null;
        return saved ? advanced : null;
    }

    private async Task<TransitStoredVersion> AdvanceVersionAsync(
        GatewayNamespace ns, TransitKeyDocument document, MaterialPartition partition, DestroyPolicy policy, TransitStoredVersion v, DateTimeOffset now, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId id))
        {
            return v with { MaterialDestroyTagged = true, MaterialDeletionRequested = true }; // no record to retire
        }

        TransitStoredVersion next = v;
        try
        {
            if (!next.MaterialDestroyTagged)
            {
                await ns.Material.MarkDestroyedAsync(partition, id, ct).ConfigureAwait(false);
                next = next with { MaterialDestroyTagged = true };
                logger.LogTransitMaterialTagged(document.Mount, document.Name, v.Version, id.Value);
            }

            if ((next.MaterialDeletionDate ?? now) <= now)
            {
                DeletionMode mode = policy.Mode == DestroyMode.Purge ? DeletionMode.Purge : DeletionMode.Window(policy.BackendRecoveryDays);
                await ns.Material.ScheduleDeletionAsync(partition, id, mode, ct).ConfigureAwait(false);
                next = next with { MaterialDeletionRequested = true };
                logger.LogTransitMaterialDeletionRequested(document.Mount, document.Name, v.Version, id.Value, mode.Kind, mode.WindowDays);
            }
            else
            {
                logger.LogTransitMaterialDeletionNotDue(
                    document.Mount, document.Name, v.Version, id.Value, next.MaterialDeletionDate?.ToString("O", CultureInfo.InvariantCulture) ?? "-");
            }
        }
        catch (StorageConflictException)
        {
            next = next with { MaterialDestroyTagged = true, MaterialDeletionRequested = true }; // already gone
            logger.LogTransitMaterialAlreadyGone(document.Mount, document.Name, v.Version, id.Value);
        }

        return next;
    }
}
