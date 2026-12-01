using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Private helpers are ordered by the flow they implement rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Core.Admin;

/// <summary>
/// The offline metadata rebuild: re-creates a namespace's metadata from the sealed descriptors in its
/// material records, as a last resort after losing the metadata store. Regular metadata backups remain the primary
/// protection.
/// </summary>
/// <remarks>
/// <list type="number">
/// <item>Offline only: the target metadata store must hold nothing for the namespace. Point the target at a new store,
/// then switch the gateway's configuration to it once the report has been reviewed.</item>
/// <item>A new namespace root key is created and wrapped by the KEK; every MAC and name hash is recomputed.</item>
/// <item>The material store is listed until two consecutive passes agree (listings can lag, for example in Secrets
/// Manager). Every record is decrypted and its authentication tag and header verified; failures are reported and
/// skipped.</item>
/// <item>Records with the destroyed tag or scheduled for deletion are skipped: a destroyed key is never resurrected.</item>
/// <item>Objects keep their identifiers and are re-created Committed, in the state recorded at creation, with the names
/// and groups recorded at creation, and marked <see cref="ManagedObject.Recovered"/>. Several records with one identifier
/// (left over from a KEK re-wrap) must hold the same material; the newest is kept, a mismatch is reported and the object
/// left out. If two objects claim one name, the newest keeps it and the conflict is reported.</item>
/// <item>KV secrets are re-created from their version records with default settings. Soft deletions, custom metadata,
/// <c>max_versions</c> and <c>cas_required</c> are not recoverable, and destroyed versions are absent.</item>
/// </list>
/// <para>Every step is logged without material.</para>
/// </remarks>
public sealed partial class MetadataRebuilder
{
    private readonly TimeProvider time;
    private readonly ILogger logger;

    /// <summary>Initializes a new instance of the <see cref="MetadataRebuilder"/> class.</summary>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger (the audit trail of the rebuild; material is never logged).</param>
    public MetadataRebuilder(TimeProvider time, ILogger logger)
    {
        this.time = time;
        this.logger = logger;
    }

    /// <summary>Gets or sets the maximum number of listing passes before giving up on a stable listing.</summary>
    public int MaxListingPasses { get; set; } = 5;

    /// <summary>Gets or sets the delay between listing passes.</summary>
    public TimeSpan ListingPassDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Rebuilds the metadata of one namespace.</summary>
    /// <param name="target">The namespace: its metadata store is the (empty) target; its material store and protector are
    /// the source.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The report.</returns>
    /// <exception cref="InvalidOperationException">The target store is not empty, or the listing never stabilized.</exception>
    public async Task<RebuildReport> RebuildAsync(GatewayNamespace target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (await HoldsDataAsync(target, cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException($"The target metadata store already holds data for namespace '{target.Id.Value}'. Rebuild into an empty store.");
        }

        LogStarted(target.Id.Value);
        (List<MaterialRecordInfo> records, int passes) = await ListStableAsync(target, cancellationToken).ConfigureAwait(false);

        using NamespaceKeyring keyring = new(time, logger, enforceRootKeyCheck: false); // a new root key, on purpose
        NamespaceKeys keys = await keyring.GetAsync(target, cancellationToken).ConfigureAwait(false);

        List<string> destroyed = [];
        List<string> pending = [];
        List<RebuildIssue> failed = [];
        List<RebuildIssue> conflicts = [];
        Dictionary<string, List<Candidate>> objects = new(StringComparer.Ordinal);
        Dictionary<(string Mount, string Path), List<Candidate>> kv = [];

        foreach (MaterialRecordInfo info in records)
        {
            if (info.IsDestroyed)
            {
                destroyed.Add(info.Id.Value);
                continue;
            }

            if (info.IsPendingDeletion)
            {
                pending.Add(info.Id.Value);
                continue;
            }

            Candidate? candidate = await ReadAsync(target, keys, info.Id, failed, cancellationToken).ConfigureAwait(false);
            if (candidate is null)
            {
                continue;
            }

            if (candidate.Header.Kind == ManagedObjectKind.KvSecretVersion)
            {
                if (candidate.Descriptor is { KvMount: { Length: > 0 } mount, KvPath: { Length: > 0 } path, KvVersion: > 0 })
                {
                    AddTo(kv, (mount, path), candidate);
                }
                else
                {
                    failed.Add(new RebuildIssue(info.Id.Value, "A KV version record without mount, path or version in its descriptor."));
                }
            }
            else
            {
                AddTo(objects, candidate.Header.ObjectId, candidate);
            }
        }

        List<RecoveredObject> recovered = await WriteObjectsAsync(target, keys, objects, conflicts, cancellationToken).ConfigureAwait(false);
        List<RecoveredKvSecret> secrets = await WriteKvAsync(target, keys, kv, conflicts, cancellationToken).ConfigureAwait(false);

        foreach (RebuildIssue issue in failed)
        {
            LogSkipped(target.Id.Value, issue.Subject, issue.Reason);
        }

        LogFinished(target.Id.Value, recovered.Count, secrets.Count, destroyed.Count + pending.Count, failed.Count, conflicts.Count);
        return new RebuildReport
        {
            Namespace = target.Id,
            RootKeyCheck = keys.CheckValue,
            ListingPasses = passes,
            MaterialRecords = records.Count,
            SkippedDestroyed = destroyed,
            SkippedPendingDeletion = pending,
            FailedVerification = failed,
            Conflicts = conflicts,
            Objects = recovered,
            KvSecrets = secrets,
        };
    }

    private static async Task<bool> HoldsDataAsync(GatewayNamespace ns, CancellationToken ct)
    {
        MetaFilter everything = new(string.Empty, new Dictionary<string, string>(StringComparer.Ordinal));
        IAsyncEnumerator<MetaEntry> first = ns.Metadata.QueryAsync(new MetaPartition(ns.Id), everything, new MetaPage(null, 1), ct).GetAsyncEnumerator(ct);
        await using (first.ConfigureAwait(false))
        {
            return await first.MoveNextAsync().ConfigureAwait(false);
        }
    }

    private static void AddTo<TKey>(Dictionary<TKey, List<Candidate>> groups, TKey key, Candidate candidate)
        where TKey : notnull
    {
        if (!groups.TryGetValue(key, out List<Candidate>? list))
        {
            list = [];
            groups[key] = list;
        }

        list.Add(candidate);
    }

    private async Task<(List<MaterialRecordInfo> Records, int Passes)> ListStableAsync(GatewayNamespace ns, CancellationToken ct)
    {
        HashSet<string>? previous = null;
        for (int pass = 1; pass <= Math.Max(2, MaxListingPasses); pass++)
        {
            if (pass > 1 && ListingPassDelay > TimeSpan.Zero)
            {
                await Task.Delay(ListingPassDelay, time, ct).ConfigureAwait(false);
            }

            List<MaterialRecordInfo> records = [];
            await foreach (MaterialRecordInfo info in ns.Material.ListAsync(new MaterialPartition(ns.Id), ct).ConfigureAwait(false))
            {
                records.Add(info);
            }

            HashSet<string> ids = new(records.Select(r => r.Id.Value + (r.IsDestroyed ? "!d" : string.Empty) + (r.IsPendingDeletion ? "!p" : string.Empty)), StringComparer.Ordinal);
            if (previous is not null && previous.SetEquals(ids))
            {
                return ([.. records.OrderBy(r => r.Id.Value, StringComparer.Ordinal)], pass);
            }

            previous = ids;
        }

        throw new InvalidOperationException("The material store listing did not stabilize; retry later or increase the number of passes.");
    }

    private static async Task<Candidate?> ReadAsync(GatewayNamespace ns, NamespaceKeys keys, MaterialRecordId id, List<RebuildIssue> failed, CancellationToken ct)
    {
        ProtectedRecord? record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), id, ct).ConfigureAwait(false);
        if (record is null)
        {
            failed.Add(new RebuildIssue(id.Value, "The record disappeared after it was listed."));
            return null;
        }

        try
        {
            (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected: null, ns.Protector, ct).ConfigureAwait(false);
            using (material)
            {
                EnvelopeHeader header = EnvelopeRecord.ReadHeader(record);
                if (!string.Equals(header.Namespace, ns.Id.Value, StringComparison.Ordinal) || !string.Equals(header.RecordId, id.Value, StringComparison.Ordinal)
                    || !ObjectId.TryParse(header.ObjectId, out _))
                {
                    failed.Add(new RebuildIssue(id.Value, "The record header does not match its namespace or record identifier."));
                    return null;
                }

                return new Candidate(id.Value, header, descriptor, Convert.ToBase64String(MetadataLayout.MaterialMac(keys, header.ObjectId, material.Span)));
            }
        }
        catch (GatewayException ex)
        {
            failed.Add(new RebuildIssue(id.Value, ex.Message));
            return null;
        }
    }

    private async Task<List<RecoveredObject>> WriteObjectsAsync(
        GatewayNamespace ns, NamespaceKeys keys, Dictionary<string, List<Candidate>> objects, List<RebuildIssue> conflicts, CancellationToken ct)
    {
        // Pick one record per identifier; several records must hold the same material (a KEK re-wrap).
        List<Candidate> chosen = [];
        foreach ((string uid, List<Candidate> group) in objects)
        {
            if (group.Select(c => c.MaterialMac).Distinct(StringComparer.Ordinal).Skip(1).Any())
            {
                conflicts.Add(new RebuildIssue(uid, "Several material records carry this object identifier with different material; the object was left out."));
                continue;
            }

            chosen.Add(group.OrderByDescending(c => c.Descriptor.Created).ThenByDescending(c => c.RecordId, StringComparer.Ordinal).First());
        }

        // Newest first, so that the newest object keeps a contested name.
        HashSet<string> taken = new(StringComparer.Ordinal);
        DateTimeOffset now = time.GetUtcNow();
        List<RecoveredObject> recovered = [];
        foreach (Candidate c in chosen.OrderByDescending(c => c.Descriptor.Created).ThenBy(c => c.Header.ObjectId, StringComparer.Ordinal))
        {
            List<string> names = [];
            foreach (string name in c.Descriptor.Names.Distinct(StringComparer.Ordinal))
            {
                if (taken.Add(name))
                {
                    names.Add(name);
                }
                else
                {
                    conflicts.Add(new RebuildIssue(c.Header.ObjectId, "A newer recovered object holds one of this object's names; the name was not given to this object."));
                }
            }

            ManagedObject obj = new()
            {
                Revision = 1,
                Uid = c.Header.ObjectId,
                Kind = c.Header.Kind,
                Status = ObjectStatus.Committed,
                State = c.Descriptor.InitialState,
                Algorithm = c.Header.Algorithm,
                LengthBits = c.Descriptor.LengthBits,
                UsageMask = c.Descriptor.UsageMask,
                Names = names,
                NameGenerations = [.. names.Select(_ => 1)],
                Groups = c.Descriptor.Groups,
                Created = c.Descriptor.Created,
                LastChange = now,
                MaterialRecordId = c.RecordId,
                MaterialLength = c.Header.LengthBytes,
                MaterialMac = c.MaterialMac,
                Recovered = true,
            };

            MetaKey key = MetadataLayout.ObjectKey(ns.Id, obj.Uid);
            if (await ns.Metadata.TryInsertAsync(key, MetadataLayout.ObjectDocument(keys, key, obj), ct).ConfigureAwait(false) is null)
            {
                throw new InvalidOperationException("The target metadata store changed during the rebuild; is a gateway using it?");
            }

            foreach (string name in names)
            {
                MetaKey nameKey = MetadataLayout.NameKey(ns.Id, MetadataLayout.NameHash(keys, name), 1);
                if (await ns.Metadata.TryInsertAsync(nameKey, MetadataLayout.NameDocument(keys, nameKey, new NameIndexEntry(obj.Uid, 1)), ct).ConfigureAwait(false) is null)
                {
                    throw new InvalidOperationException("The target metadata store changed during the rebuild; is a gateway using it?");
                }
            }

            LogObjectRecovered(ns.Id.Value, obj.Uid, obj.Kind);
            recovered.Add(new RecoveredObject(obj.Uid, obj.Kind, obj.State, names, c.RecordId));
        }

        return [.. recovered.OrderBy(r => r.Uid, StringComparer.Ordinal)];
    }

    private async Task<List<RecoveredKvSecret>> WriteKvAsync(
        GatewayNamespace ns, NamespaceKeys keys, Dictionary<(string Mount, string Path), List<Candidate>> secrets, List<RebuildIssue> conflicts, CancellationToken ct)
    {
        List<RecoveredKvSecret> recovered = [];
        foreach (((string mount, string path), List<Candidate> group) in secrets.OrderBy(p => p.Key.Mount, StringComparer.Ordinal).ThenBy(p => p.Key.Path, StringComparer.Ordinal))
        {
            List<KvStoredVersion> versions = [];
            foreach (IGrouping<int, Candidate> byVersion in group.GroupBy(c => c.Descriptor.KvVersion!.Value).OrderBy(g => g.Key))
            {
                // Same version, same material: a re-wrap. Different material: an orphan from a lost compare-and-swap
                // race; the winner cannot be told apart, so the earliest is kept and the choice reported.
                if (byVersion.Select(c => c.MaterialMac).Distinct(StringComparer.Ordinal).Skip(1).Any())
                {
                    conflicts.Add(new RebuildIssue($"{mount}/{path}#v{byVersion.Key}", "Several records claim this KV version with different values; the earliest was kept. Verify it."));
                }

                Candidate c = byVersion.OrderBy(x => x.Descriptor.Created).ThenBy(x => x.RecordId, StringComparer.Ordinal).First();
                versions.Add(new KvStoredVersion
                {
                    Version = byVersion.Key,
                    Uid = c.Header.ObjectId,
                    RecordId = c.RecordId,
                    MaterialMac = c.MaterialMac,
                    Length = c.Header.LengthBytes,
                    Created = c.Descriptor.Created,
                });
            }

            KvContainer container = new()
            {
                Revision = 1,
                Mount = mount,
                Path = path,
                Generation = 1,
                CurrentVersion = versions[^1].Version,
                Created = versions.Min(v => v.Created),
                Updated = versions.Max(v => v.Created),
                Versions = versions,
            };

            MetaKey key = MetadataLayout.KvContainerKey(ns.Id, MetadataLayout.KvPathHash(keys, mount, path), 1);
            if (await ns.Metadata.TryInsertAsync(key, MetadataLayout.KvDocument(keys, key, container), ct).ConfigureAwait(false) is null)
            {
                throw new InvalidOperationException("The target metadata store changed during the rebuild; is a gateway using it?");
            }

            LogKvRecovered(ns.Id.Value, mount, versions.Count);
            recovered.Add(new RecoveredKvSecret(mount, path, [.. versions.Select(v => v.Version)]));
        }

        return recovered;
    }

    [LoggerMessage(EventId = 1201, Level = LogLevel.Warning, Message = "Metadata rebuild of namespace {Namespace} started")]
    private partial void LogStarted(string @namespace);

    [LoggerMessage(EventId = 1202, Level = LogLevel.Information, Message = "Rebuild of {Namespace}: recovered object {ObjectId} ({Kind})")]
    private partial void LogObjectRecovered(string @namespace, string objectId, ManagedObjectKind kind);

    [LoggerMessage(EventId = 1203, Level = LogLevel.Information, Message = "Rebuild of {Namespace}: recovered a KV secret in mount {Mount} with {Versions} version(s)")]
    private partial void LogKvRecovered(string @namespace, string mount, int versions);

    [LoggerMessage(EventId = 1204, Level = LogLevel.Warning, Message = "Rebuild of {Namespace}: skipped material record {RecordId}: {Reason}")]
    private partial void LogSkipped(string @namespace, string recordId, string reason);

    [LoggerMessage(EventId = 1205, Level = LogLevel.Warning, Message = "Metadata rebuild of namespace {Namespace} finished: {Objects} object(s), {Secrets} KV secret(s), {Deleted} destroyed or pending record(s) skipped, {Failed} failed verification, {Conflicts} conflict(s)")]
    private partial void LogFinished(string @namespace, int objects, int secrets, int deleted, int failed, int conflicts);

    private sealed record Candidate(string RecordId, EnvelopeHeader Header, SealedDescriptor Descriptor, string MaterialMac);
}
