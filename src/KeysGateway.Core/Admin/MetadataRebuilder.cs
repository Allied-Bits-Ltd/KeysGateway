using System.Globalization;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Transit;
using KeysGateway.Core.Translations;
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
/// <item>Every choice between competing records rests on the records' contents (creation time, KV or Transit version,
/// Transit generation); each one is logged as a warning and listed in <see cref="RebuildReport.Decisions"/>. Forging a
/// record with chosen contents needs the right to encrypt under the KEK. Putting back a genuine record needs only write
/// access to the material store: a copy of a record that was purged, or a record whose destroyed tag was removed. Such a
/// record decrypts and verifies like any other, and its creation time is the writer's clock at the time.</item>
/// <item>What the rebuild can tell apart: records that do not decrypt under the KEK or whose header names another
/// namespace or record identifier (failed verification); descriptors with a version or generation the services never
/// write (failed verification); several records of one version with different material (a conflict). What it cannot
/// tell apart: whether a record was ever referenced by the metadata, whether it was purged or destroyed and put back,
/// and which of several records of one version is the committed one when the writers' clocks disagree. The services
/// purge the records that a lost race or a failed write leaves behind, and tag them as destroyed when the purge fails,
/// so that such records rarely reach a rebuild.</item>
/// <item>KV secrets are re-created from their version records with default settings. Soft deletions, custom metadata,
/// <c>max_versions</c> and <c>cas_required</c> are not recoverable, and destroyed versions are absent.</item>
/// <item>Transit keys are re-created from their version records with their versions and key type and default settings
/// (<c>min_decryption_version</c>, <c>min_encryption_version</c> and <c>deletion_allowed</c> are not recoverable; each key
/// with more than one version is listed in <see cref="RebuildReport.Warnings"/>, because its retired versions decrypt
/// again). Of several records of one version, the newest by creation time is kept: when a leftover of a failed write
/// survives, the retry's record is usually the newer one. A
/// deleted key's records carry the destroyed tag, so the key stays deleted. Of a name that was deleted and created again,
/// only the newest generation's records are restored (records without a generation count as the first); the records of
/// earlier generations are reported, and the key keeps its generation number.</item>
/// </list>
/// <para>Every step is logged without material.</para>
/// </remarks>
public sealed class MetadataRebuilder
{
    private const string RuleNewestRecord = "newest-record";
    private const string RuleNewestObject = "newest-object";
    private const string RuleHighestVersion = "highest-version";
    private const string RuleNewestGeneration = "newest-generation";
    private const string MinDecryptionSetting = "min_decryption_version";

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
            throw new InvalidOperationException(CoreMessages.RebuildTargetNotEmpty.Filled(target.Id.Value));
        }

        logger.LogRebuildTargetEmpty(target.Id.Value);
        logger.LogRebuildStarted(target.Id.Value);
        (List<MaterialRecordInfo> records, int passes) = await ListStableAsync(target, cancellationToken).ConfigureAwait(false);

        using NamespaceKeyring keyring = new(time, logger, enforceRootKeyCheck: false); // a new root key, on purpose
        NamespaceKeys keys = await keyring.GetAsync(target, cancellationToken).ConfigureAwait(false);

        List<string> destroyed = [];
        List<string> pending = [];
        List<RebuildIssue> failed = [];
        List<RebuildIssue> conflicts = [];
        List<RebuildDecision> decisions = [];
        Dictionary<string, List<Candidate>> objects = new(StringComparer.Ordinal);
        Dictionary<(string Mount, string Path), List<Candidate>> kv = [];
        Dictionary<(string Mount, string Name), List<Candidate>> transit = [];

        foreach (MaterialRecordInfo info in records)
        {
            if (info.IsDestroyed)
            {
                logger.LogRebuildRecordSkipped(target.Id.Value, info.Id.Value, "destroyed");
                destroyed.Add(info.Id.Value);
                continue;
            }

            if (info.IsPendingDeletion)
            {
                logger.LogRebuildRecordSkipped(target.Id.Value, info.Id.Value, "pending-deletion");
                pending.Add(info.Id.Value);
                continue;
            }

            Candidate? candidate = await ReadAsync(target, keys, info.Id, failed, cancellationToken).ConfigureAwait(false);
            if (candidate is null)
            {
                logger.LogRebuildRecordFailed(target.Id.Value, info.Id.Value, failed[^1].Reason);
                continue;
            }

            logger.LogRebuildRecordRead(
                target.Id.Value, info.Id.Value, candidate.Header.ObjectId, candidate.Header.Kind, candidate.Descriptor.Created.ToString("O", System.Globalization.CultureInfo.InvariantCulture));

            if (candidate.Header.Kind == ManagedObjectKind.KvSecretVersion)
            {
                if (candidate.Descriptor is { KvMount: { Length: > 0 } mount, KvPath: { Length: > 0 } path, KvVersion: > 0 })
                {
                    if (OutOfRange(candidate) is { } reason)
                    {
                        failed.Add(new RebuildIssue(info.Id.Value, reason));
                        logger.LogRebuildRecordFailed(target.Id.Value, info.Id.Value, reason);
                    }
                    else
                    {
                        AddTo(kv, (mount, path), candidate);
                    }
                }
                else
                {
                    failed.Add(new RebuildIssue(info.Id.Value, CoreMessages.RebuildKvDescriptorIncomplete.CurrentValue));
                    logger.LogRebuildRecordFailed(target.Id.Value, info.Id.Value, failed[^1].Reason);
                }
            }
            else if (candidate.Header.Kind == ManagedObjectKind.TransitKeyVersion)
            {
                if (candidate.Descriptor is { TransitMount: { Length: > 0 } mount, TransitKey: { Length: > 0 } name, TransitVersion: > 0 }
                    && TransitKeyTypes.Lookup(candidate.Descriptor.TransitKeyType) == TransitKeyTypeLookup.Supported)
                {
                    if (OutOfRange(candidate) is { } reason)
                    {
                        failed.Add(new RebuildIssue(info.Id.Value, reason));
                        logger.LogRebuildRecordFailed(target.Id.Value, info.Id.Value, reason);
                    }
                    else
                    {
                        AddTo(transit, (mount, name), candidate);
                    }
                }
                else
                {
                    failed.Add(new RebuildIssue(info.Id.Value, CoreMessages.RebuildTransitDescriptorIncomplete.CurrentValue));
                    logger.LogRebuildRecordFailed(target.Id.Value, info.Id.Value, failed[^1].Reason);
                }
            }
            else
            {
                AddTo(objects, candidate.Header.ObjectId, candidate);
            }
        }

        List<RecoveredObject> recovered = await WriteObjectsAsync(target, keys, objects, conflicts, decisions, cancellationToken).ConfigureAwait(false);
        List<RecoveredKvSecret> secrets = await WriteKvAsync(target, keys, kv, conflicts, decisions, cancellationToken).ConfigureAwait(false);
        List<RebuildIssue> warnings = [];
        List<RecoveredTransitKey> transitKeys = await WriteTransitAsync(target, keys, transit, conflicts, decisions, warnings, cancellationToken).ConfigureAwait(false);

        foreach (RebuildIssue issue in failed)
        {
            logger.LogRebuildSkipped(target.Id.Value, issue.Subject, issue.Reason);
        }

        if (decisions.Count > 0)
        {
            logger.LogRebuildDecisions(target.Id.Value, decisions.Count);
        }

        logger.LogRebuildFinished(target.Id.Value, recovered.Count, secrets.Count, destroyed.Count + pending.Count, failed.Count, conflicts.Count);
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
            Decisions = decisions,
            Warnings = warnings,
            Objects = recovered,
            KvSecrets = secrets,
            TransitKeys = transitKeys,
        };
    }

    // A version or generation the services never write fails verification: a version of int.MaxValue would make the
    // next write or rotation overflow, and a generation near int.MaxValue would make the rebuild write that many ended
    // generations. KV versions go up to KvService.MaxVersionNumber; Transit versions up to the most versions a key may
    // have (rotation stops there); Transit generations up to the highest the key lookup supports.
    private static string? OutOfRange(Candidate candidate)
    {
        SealedDescriptor d = candidate.Descriptor;
        if (d.KvVersion is int kv and (< 1 or > KvService.MaxVersionNumber))
        {
            return CoreMessages.RebuildKvVersionOutOfRange.Filled(kv, KvService.MaxVersionNumber);
        }

        if (d.TransitVersion is int version and (< 1 or > TransitService.DefaultMaxVersions))
        {
            return CoreMessages.RebuildTransitVersionOutOfRange.Filled(version, TransitService.DefaultMaxVersions);
        }

        if (d.TransitGeneration is int generation and (< 1 or > TransitService.MaxGenerationNumber))
        {
            return CoreMessages.RebuildTransitGenerationOutOfRange.Filled(generation, TransitService.MaxGenerationNumber);
        }

        return null;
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

            logger.LogRebuildListingPass(ns.Id.Value, pass, records.Count);
            HashSet<string> ids = new(records.Select(r => r.Id.Value + (r.IsDestroyed ? "!d" : string.Empty) + (r.IsPendingDeletion ? "!p" : string.Empty)), StringComparer.Ordinal);
            if (previous is not null && previous.SetEquals(ids))
            {
                logger.LogRebuildListingStable(ns.Id.Value, pass, records.Count);
                return ([.. records.OrderBy(r => r.Id.Value, StringComparer.Ordinal)], pass);
            }

            previous = ids;
        }

        throw new InvalidOperationException(CoreMessages.RebuildListingUnstable.CurrentValue);
    }

    private async Task<Candidate?> ReadAsync(GatewayNamespace ns, NamespaceKeys keys, MaterialRecordId id, List<RebuildIssue> failed, CancellationToken ct)
    {
        ProtectedRecord? record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), id, ct).ConfigureAwait(false);
        if (record is null)
        {
            failed.Add(new RebuildIssue(id.Value, CoreMessages.RebuildRecordDisappeared.CurrentValue));
            return null;
        }

        try
        {
            (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected: null, ns.Protector, logger, ct).ConfigureAwait(false);
            using (material)
            {
                EnvelopeHeader header = EnvelopeRecord.ReadHeader(record);
                if (!string.Equals(header.Namespace, ns.Id.Value, StringComparison.Ordinal) || !string.Equals(header.RecordId, id.Value, StringComparison.Ordinal)
                    || !ObjectId.TryParse(header.ObjectId, out _))
                {
                    failed.Add(new RebuildIssue(id.Value, CoreMessages.RebuildHeaderMismatch.CurrentValue));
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
        GatewayNamespace ns, NamespaceKeys keys, Dictionary<string, List<Candidate>> objects, List<RebuildIssue> conflicts, List<RebuildDecision> decisions, CancellationToken ct)
    {
        // Pick one record per identifier; several records must hold the same material (a KEK re-wrap).
        List<Candidate> chosen = [];
        foreach ((string uid, List<Candidate> group) in objects)
        {
            if (group.Select(c => c.MaterialMac).Distinct(StringComparer.Ordinal).Skip(1).Any())
            {
                logger.LogRebuildObjectConflict(ns.Id.Value, group.Count, uid);
                conflicts.Add(new RebuildIssue(uid, CoreMessages.RebuildObjectConflict.CurrentValue));
                continue;
            }

            Candidate pick = group.OrderByDescending(c => c.Descriptor.Created).ThenByDescending(c => c.RecordId, StringComparer.Ordinal).First();
            logger.LogRebuildObjectChosen(ns.Id.Value, uid, group.Count, pick.RecordId);
            if (group.Count > 1)
            {
                Decide(ns, decisions, uid, RuleNewestRecord, group, pick);
            }

            chosen.Add(pick);
        }

        // Newest first, so that the newest object keeps a contested name.
        List<Candidate> ordered = [.. chosen.OrderByDescending(c => c.Descriptor.Created).ThenBy(c => c.Header.ObjectId, StringComparer.Ordinal)];
        foreach (IGrouping<string, Candidate> claimants in ordered
            .SelectMany(c => c.Descriptor.Names.Distinct(StringComparer.Ordinal).Select(name => (Name: name, Candidate: c)))
            .GroupBy(p => p.Name, p => p.Candidate, StringComparer.Ordinal)
            .Where(g => g.Skip(1).Any())
            .OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            Decide(ns, decisions, claimants.Key, RuleNewestObject, [.. claimants], claimants.First());
        }

        HashSet<string> taken = new(StringComparer.Ordinal);
        DateTimeOffset now = time.GetUtcNow();
        List<RecoveredObject> recovered = [];
        foreach (Candidate c in ordered)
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
                    logger.LogRebuildNameConflict(ns.Id.Value, c.Header.ObjectId);
                    conflicts.Add(new RebuildIssue(c.Header.ObjectId, CoreMessages.RebuildNameConflict.CurrentValue));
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
                throw new InvalidOperationException(CoreMessages.RebuildTargetChanged.CurrentValue);
            }

            foreach (string name in names)
            {
                MetaKey nameKey = MetadataLayout.NameKey(ns.Id, MetadataLayout.NameHash(keys, name), 1);
                if (await ns.Metadata.TryInsertAsync(nameKey, MetadataLayout.NameDocument(keys, nameKey, new NameIndexEntry(obj.Uid, 1)), ct).ConfigureAwait(false) is null)
                {
                    throw new InvalidOperationException(CoreMessages.RebuildTargetChanged.CurrentValue);
                }
            }

            logger.LogRebuildObjectRecovered(ns.Id.Value, obj.Uid, obj.Kind);
            recovered.Add(new RecoveredObject(obj.Uid, obj.Kind, obj.State, names, c.RecordId));
        }

        return [.. recovered.OrderBy(r => r.Uid, StringComparer.Ordinal)];
    }

    private async Task<List<RecoveredKvSecret>> WriteKvAsync(
        GatewayNamespace ns,
        NamespaceKeys keys,
        Dictionary<(string Mount, string Path), List<Candidate>> secrets,
        List<RebuildIssue> conflicts,
        List<RebuildDecision> decisions,
        CancellationToken ct)
    {
        List<RecoveredKvSecret> recovered = [];
        foreach (((string mount, string path), List<Candidate> group) in secrets.OrderBy(p => p.Key.Mount, StringComparer.Ordinal).ThenBy(p => p.Key.Path, StringComparer.Ordinal))
        {
            List<KvStoredVersion> versions = [];
            List<Candidate> picks = [];
            foreach (IGrouping<int, Candidate> byVersion in group.GroupBy(c => c.Descriptor.KvVersion!.Value).OrderBy(g => g.Key))
            {
                // Same version, same material: a re-wrap. Different material: a record that a lost compare-and-swap race
                // or a failed write of the version list left behind. The gateway purges such records, or tags them as
                // destroyed when the purge fails, so they are skipped above; one survives only when the outcome of the
                // failed write stayed unknown until the instance stopped, or when someone put a record back. After a
                // failed write, the retry stores a second record for the same version and commits that one, so the
                // newest is kept, as for Transit, and the choice is reported. The creation time comes from the writers'
                // clocks, so a retry on an instance whose clock is behind loses; the report lets an operator check.
                int records = byVersion.Count();
                if (byVersion.Select(c => c.MaterialMac).Distinct(StringComparer.Ordinal).Skip(1).Any())
                {
                    logger.LogRebuildKvVersionConflict(ns.Id.Value, records, mount, byVersion.Key);
                    conflicts.Add(new RebuildIssue($"{mount}/{path}#v{byVersion.Key}", CoreMessages.RebuildKvVersionConflict.CurrentValue));
                }

                Candidate c = byVersion.OrderByDescending(x => x.Descriptor.Created).ThenByDescending(x => x.RecordId, StringComparer.Ordinal).First();
                logger.LogRebuildKvVersionChosen(ns.Id.Value, mount, byVersion.Key, records, c.RecordId);
                if (records > 1)
                {
                    Decide(ns, decisions, string.Create(CultureInfo.InvariantCulture, $"{mount}/{path}#v{byVersion.Key}"), RuleNewestRecord, [.. byVersion], c);
                }

                picks.Add(c);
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

            // The highest version found becomes the current one; a forged record with a higher version would win.
            if (picks.Count > 1)
            {
                Decide(ns, decisions, $"{mount}/{path}", RuleHighestVersion, picks, picks[^1]);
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
                throw new InvalidOperationException(CoreMessages.RebuildTargetChanged.CurrentValue);
            }

            logger.LogRebuildKvRecovered(ns.Id.Value, mount, versions.Count);
            recovered.Add(new RecoveredKvSecret(mount, path, [.. versions.Select(v => v.Version)]));
        }

        return recovered;
    }

    private void Decide(GatewayNamespace ns, List<RebuildDecision> decisions, string subject, string rule, IReadOnlyList<Candidate> candidates, Candidate chosen)
    {
        List<string> ids = [.. candidates.Select(c => c.RecordId).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
        logger.LogRebuildDecision(ns.Id.Value, subject, ids.Count, string.Join(", ", ids), chosen.RecordId, rule);
        decisions.Add(new RebuildDecision(subject, rule, ids, chosen.RecordId));
    }

    private async Task<List<RecoveredTransitKey>> WriteTransitAsync(
        GatewayNamespace ns,
        NamespaceKeys keys,
        Dictionary<(string Mount, string Name), List<Candidate>> transitKeys,
        List<RebuildIssue> conflicts,
        List<RebuildDecision> decisions,
        List<RebuildIssue> warnings,
        CancellationToken ct)
    {
        List<RecoveredTransitKey> recovered = [];
        foreach (((string mount, string name), List<Candidate> all) in transitKeys.OrderBy(p => p.Key.Mount, StringComparer.Ordinal).ThenBy(p => p.Key.Name, StringComparer.Ordinal))
        {
            // A name deleted and created again: records of an earlier generation whose retirement never completed are
            // not part of the live key.
            int generation = all.Max(Generation);
            List<Candidate> group = [.. all.Where(c => Generation(c) == generation)];
            if (group.Count < all.Count)
            {
                foreach (int earlier in all.Select(Generation).Where(g => g != generation).Distinct().Order())
                {
                    conflicts.Add(new RebuildIssue($"{mount}/{name}@g{earlier}", CoreMessages.RebuildTransitOlderGeneration.CurrentValue));
                }

                logger.LogRebuildTransitGenerationChosen(ns.Id.Value, mount, name, generation, all.Count - group.Count);
                Decide(ns, decisions, $"{mount}/{name}", RuleNewestGeneration, all, group[0]);
            }

            List<Candidate> picks = [];

            List<TransitStoredVersion> versions = [];
            foreach (IGrouping<int, Candidate> byVersion in group.GroupBy(c => c.Descriptor.TransitVersion!.Value).OrderBy(g => g.Key))
            {
                // Same version, same material: a re-wrap. Different material: a record that a write of the key document
                // left behind. A create or rotation stores the version's record first and then writes the document; when
                // that write fails, the record is purged (or tagged as destroyed, and skipped above) once the gateway
                // knows that the write did not take effect. Only a record whose outcome stayed unknown until the instance
                // stopped, or a record someone put back, gets here. The retry stores a second record for the same
                // version and commits that one; it is usually the newer one, so the newest is kept, and the choice is
                // reported. (Keeping the earliest would restore the leftover, and every ciphertext under the version
                // would stop decrypting.) The creation time comes from the writers' clocks, which can disagree.
                int records = byVersion.Count();
                int materials = byVersion.Select(c => c.MaterialMac).Distinct(StringComparer.Ordinal).Count();
                if (materials > 1)
                {
                    conflicts.Add(new RebuildIssue($"{mount}/{name}#v{byVersion.Key}", CoreMessages.RebuildTransitVersionConflict.CurrentValue));
                }

                Candidate c = byVersion.OrderByDescending(x => x.Descriptor.Created).ThenByDescending(x => x.RecordId, StringComparer.Ordinal).First();
                logger.LogRebuildTransitVersionChosen(ns.Id.Value, mount, name, byVersion.Key, records, materials, c.RecordId);
                if (records > 1)
                {
                    Decide(ns, decisions, string.Create(CultureInfo.InvariantCulture, $"{mount}/{name}#v{byVersion.Key}"), RuleNewestRecord, [.. byVersion], c);
                }

                picks.Add(c);
                versions.Add(new TransitStoredVersion
                {
                    Version = byVersion.Key,
                    Uid = c.Header.ObjectId,
                    RecordId = c.RecordId,
                    MaterialMac = c.MaterialMac,
                    Length = c.Header.LengthBytes,
                    Created = c.Descriptor.Created,
                });
            }

            // The highest version found becomes the latest one; a forged record with a higher version would win.
            if (picks.Count > 1)
            {
                Decide(ns, decisions, $"{mount}/{name}", RuleHighestVersion, picks, picks[^1]);
            }

            // Settings are not in the records: the key comes back with default settings and the newest version's type.
            TransitKeyTypes.Lookup(group.MaxBy(x => x.Descriptor.TransitVersion)!.Descriptor.TransitKeyType, out TransitKeyType type);
            TransitKeyDocument document = new()
            {
                Revision = 1,
                Mount = mount,
                Name = name,
                Generation = generation,
                Type = TransitKeyTypes.Name(type),
                LatestVersion = versions[^1].Version,
                Created = versions.Min(v => v.Created),
                Updated = versions.Max(v => v.Created),
                Versions = versions,
            };

            // The key keeps its generation, so that the versions added after the rebuild carry the same generation as the
            // restored ones. The generations before it are written as ended, without versions, as a key lookup expects.
            for (int g = 1; g <= generation; g++)
            {
                TransitKeyDocument written = g == generation
                    ? document
                    : document with { Generation = g, Deleted = true, LatestVersion = 0, Versions = [] };
                MetaKey key = MetadataLayout.TransitKeyKey(ns.Id, MetadataLayout.TransitNameHash(keys, mount, name), g);
                if (await ns.Metadata.TryInsertAsync(key, MetadataLayout.TransitDocument(keys, key, written), ct).ConfigureAwait(false) is null)
                {
                    throw new InvalidOperationException(CoreMessages.RebuildTargetChanged.CurrentValue);
                }
            }

            logger.LogRebuildTransitRecovered(ns.Id.Value, name, mount, versions.Count);
            recovered.Add(new RecoveredTransitKey(mount, name, [.. versions.Select(v => v.Version)]));

            // The minimum decryption version is not in the records, so it is back at 1: a version that was retired (for
            // example after a compromise) decrypts again. With one version there is nothing to retire.
            if (versions.Count > 1)
            {
                logger.LogRebuildTransitMinDecryptionReset(ns.Id.Value, mount, name, versions.Count, MinDecryptionSetting);
                warnings.Add(new RebuildIssue($"{mount}/{name}", CoreMessages.RebuildTransitMinDecryptionReset.Filled(versions.Count, MinDecryptionSetting)));
            }
        }

        return recovered;
    }

    private static int Generation(Candidate candidate) => candidate.Descriptor.TransitGeneration ?? 1;

    private sealed record Candidate(string RecordId, EnvelopeHeader Header, SealedDescriptor Descriptor, string MaterialMac);
}
