using System.Globalization;
using System.Security.Cryptography;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Transit;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Admin;

/// <summary>
/// The offline consistency check of a namespace: verifies every metadata document and index
/// entry, the name and KV indexes, and the links between metadata and material. Read-only; it never repairs anything.
/// </summary>
/// <remarks>
/// <para>Checked: the namespace root key unwraps; every document's MAC; that each document sits under the key its
/// content implies; the index fields; name index entries of committed objects; that no name is held by two live
/// objects; that every live object, KV version and Transit key version has its material record (and that it is not
/// being deleted); and unreferenced material records, untagged (<c>MATERIAL_ORPHANED</c>) or tagged as destroyed
/// (<c>MATERIAL_LEFTOVER</c>). With <c>deep</c>, every live material record is also decrypted and its MAC compared,
/// which needs KEK unwrap rights and costs one unwrap per record.</para>
/// <para>Material stores with eventually consistent listings (AWS Secrets Manager) can report a just-created record as
/// missing for a few minutes; re-run the check before acting on such a finding.</para>
/// </remarks>
public static class MetadataConsistencyChecker
{
    private const int PageSize = 500;

    /// <summary>Checks one namespace.</summary>
    /// <param name="ns">The namespace (its metadata store, material store and protector).</param>
    /// <param name="deep">Decrypt and verify every live material record.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The report.</returns>
    public static Task<ConsistencyReport> CheckAsync(GatewayNamespace ns, bool deep, CancellationToken cancellationToken)
        => CheckAsync(ns, deep, NullLogger.Instance, cancellationToken);

    /// <summary>Checks one namespace, logging each step (Debug).</summary>
    /// <param name="ns">The namespace (its metadata store, material store and protector).</param>
    /// <param name="deep">Decrypt and verify every live material record.</param>
    /// <param name="logger">The logger. Material and secrets are never logged.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The report.</returns>
    public static async Task<ConsistencyReport> CheckAsync(GatewayNamespace ns, bool deep, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(logger);
        List<ConsistencyFinding> findings = [];
        List<MetaEntry> entries = await ReadAllAsync(ns, cancellationToken).ConfigureAwait(false);
        logger.LogCheckStarted(ns.Id.Value, deep, entries.Count);

        NamespaceKeys? keys = null;
        ConsistencyReport report;
        try
        {
            try
            {
                keys = await NamespaceKeyring.LoadExistingAsync(ns, logger, cancellationToken).ConfigureAwait(false);
            }
            catch (GatewayException ex)
            {
                logger.LogCheckRootKeyUnusable(ns.Id.Value, ex.Message);
                findings.Add(Error("ROOT_KEY_UNUSABLE", MetadataLayout.RootKey, CoreMessages.FindingRootKeyUnusable.Filled(ex.Message)));
                return Finish(new ConsistencyReport { Namespace = ns.Id, Deep = deep, Findings = findings }, logger);
            }

            report = await CheckOrReportAsync(ns, keys, entries, deep, findings, logger, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            keys?.Dispose();
        }

        return Finish(report, logger);
    }

    private static ConsistencyReport Finish(ConsistencyReport report, ILogger logger)
    {
        if (logger.IsEnabled(LogLevel.Debug))
        {
            foreach (ConsistencyFinding finding in report.Findings)
            {
                logger.LogCheckFinding(report.Namespace.Value, finding.Severity, finding.Code, finding.Subject);
            }
        }

        logger.LogCheckFinished(report.Namespace.Value, report.Findings.Count);
        return report;
    }

    private static async Task<ConsistencyReport> CheckOrReportAsync(
        GatewayNamespace ns, NamespaceKeys? keys, List<MetaEntry> entries, bool deep, List<ConsistencyFinding> findings, ILogger logger, CancellationToken ct)
    {
        if (keys is null)
        {
            logger.LogCheckRootKeyAbsent(ns.Id.Value, entries.Count);
            if (entries.Count > 0)
            {
                findings.Add(Error("ROOT_KEY_MISSING", MetadataLayout.RootKey, CoreMessages.FindingRootKeyMissing.CurrentValue));
            }
            else
            {
                findings.Add(new ConsistencyFinding(FindingSeverity.Info, "EMPTY", ns.Id.Value, CoreMessages.FindingEmpty.CurrentValue));
            }

            return new ConsistencyReport { Namespace = ns.Id, Deep = deep, Findings = findings };
        }

        logger.LogCheckRootKeyLoaded(ns.Id.Value);
        return await CheckWithKeysAsync(ns, keys, entries, deep, findings, logger, ct).ConfigureAwait(false);
    }

    private static async Task<ConsistencyReport> CheckWithKeysAsync(
        GatewayNamespace ns, NamespaceKeys keys, List<MetaEntry> entries, bool deep, List<ConsistencyFinding> findings, ILogger logger, CancellationToken ct)
    {
        Dictionary<string, ManagedObject> objects = new(StringComparer.Ordinal);
        Dictionary<string, NameIndexEntry> names = new(StringComparer.Ordinal);
        List<KvContainer> containers = [];
        List<TransitKeyDocument> transitKeys = [];

        foreach (MetaEntry entry in entries)
        {
            string key = entry.Key.Key;
            if (string.Equals(key, MetadataLayout.RootKey, StringComparison.Ordinal))
            {
                continue;
            }

            if (key.StartsWith(MetadataLayout.ObjectPrefix, StringComparison.Ordinal))
            {
                if (TryVerify(keys, entry, findings, out ManagedObject? obj))
                {
                    CheckObjectDocument(keys, ns, entry, obj, findings);
                    objects[obj.Uid] = obj;
                }
            }
            else if (key.StartsWith(MetadataLayout.NamePrefix, StringComparison.Ordinal))
            {
                if (TryVerify(keys, entry, findings, out NameIndexEntry? name))
                {
                    if (!key.EndsWith(string.Create(CultureInfo.InvariantCulture, $":g{name.Generation}"), StringComparison.Ordinal))
                    {
                        findings.Add(Error("KEY_MISMATCH", key, CoreMessages.FindingNameIndexGenerationMismatch.CurrentValue));
                    }

                    names[key] = name;
                }
            }
            else if (key.StartsWith(MetadataLayout.KvPrefix, StringComparison.Ordinal))
            {
                if (TryVerify(keys, entry, findings, out KvContainer? container))
                {
                    CheckKvDocument(keys, ns, entry, container, findings);
                    containers.Add(container);
                }
            }
            else if (key.StartsWith(MetadataLayout.TransitPrefix, StringComparison.Ordinal))
            {
                if (TryVerify(keys, entry, findings, out TransitKeyDocument? document))
                {
                    CheckTransitDocument(keys, ns, entry, document, findings);
                    transitKeys.Add(document);
                }
            }
            else
            {
                findings.Add(Warning("UNKNOWN_KEY", key, CoreMessages.FindingUnknownKey.CurrentValue));
            }
        }

        logger.LogCheckDocumentsVerified(ns.Id.Value, objects.Count, names.Count, containers.Count, findings.Count);

        // Name index: every committed object's names must point back at it, and no name may be held twice.
        Dictionary<string, List<string>> holders = new(StringComparer.Ordinal);
        foreach (ManagedObject obj in objects.Values.Where(o => o.Status == ObjectStatus.Committed))
        {
            if (obj.NameGenerations.Count != obj.Names.Count)
            {
                findings.Add(Error("NAME_GENERATIONS", MetadataLayout.ObjectPrefix + obj.Uid, CoreMessages.FindingNameGenerationsMismatch.CurrentValue));
                continue;
            }

            for (int i = 0; i < obj.Names.Count; i++)
            {
                string nameKey = MetadataLayout.NameKey(ns.Id, MetadataLayout.NameHash(keys, obj.Names[i]), obj.NameGenerations[i]).Key;
                if (!names.TryGetValue(nameKey, out NameIndexEntry? entry) || !string.Equals(entry.Uid, obj.Uid, StringComparison.Ordinal))
                {
                    findings.Add(Error("NAME_INDEX_MISSING", MetadataLayout.ObjectPrefix + obj.Uid, CoreMessages.FindingNameIndexMissing.CurrentValue));
                }

                if (obj.State is not (ObjectState.Destroyed or ObjectState.DestroyedCompromised))
                {
                    if (!holders.TryGetValue(obj.Names[i], out List<string>? list))
                    {
                        list = [];
                        holders[obj.Names[i]] = list;
                    }

                    list.Add(obj.Uid);
                }
            }
        }

        foreach (List<string> uids in holders.Values.Where(h => h.Count > 1))
        {
            findings.Add(Error("DUPLICATE_NAME", string.Join(",", uids), CoreMessages.FindingDuplicateName.CurrentValue));
        }

        foreach ((string key, NameIndexEntry entry) in names)
        {
            if (!objects.ContainsKey(entry.Uid))
            {
                findings.Add(Error("NAME_DANGLING", key, CoreMessages.FindingNameDangling.CurrentValue));
            }
        }

        // Material links.
        Dictionary<string, MaterialRecordInfo> listed = new(StringComparer.Ordinal);
        await foreach (MaterialRecordInfo info in ns.Material.ListAsync(new MaterialPartition(ns.Id), ct).ConfigureAwait(false))
        {
            listed[info.Id.Value] = info;
        }

        HashSet<string> referenced = new(StringComparer.Ordinal);
        List<(string Subject, string RecordId, Func<Task> Deep)> live = [];
        foreach (ManagedObject obj in objects.Values)
        {
            if (obj.MaterialRecordId is { } rid)
            {
                referenced.Add(rid);
            }

            if (obj.Status != ObjectStatus.Committed || obj.MaterialDeletionRequested || obj.State is ObjectState.Destroyed or ObjectState.DestroyedCompromised)
            {
                continue;
            }

            string subject = MetadataLayout.ObjectPrefix + obj.Uid;
            if (!MaterialRecordId.TryParse(obj.MaterialRecordId, out MaterialRecordId recordId) || obj.MaterialMac is null)
            {
                findings.Add(Error("MATERIAL_POINTER", subject, CoreMessages.FindingObjectMaterialPointer.CurrentValue));
                continue;
            }

            live.Add((subject, recordId.Value, () => VerifyObjectMaterialAsync(ns, keys, obj, recordId, logger, ct)));
        }

        int versions = 0;
        foreach (KvContainer container in containers)
        {
            versions += container.Versions.Count;
            foreach (KvStoredVersion v in container.Trimmed)
            {
                referenced.Add(v.RecordId); // trimmed, still retiring under the destroy policy
            }

            foreach (KvStoredVersion v in container.Versions)
            {
                referenced.Add(v.RecordId);
                if (container.MetadataDeleted || v.Destroyed)
                {
                    continue;
                }

                string subject = MetadataLayout.KvContainerKey(ns.Id, MetadataLayout.KvPathHash(keys, container.Mount, container.Path), container.Generation).Key
                    + string.Create(CultureInfo.InvariantCulture, $"#v{v.Version}");
                if (!MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId recordId))
                {
                    findings.Add(Error("MATERIAL_POINTER", subject, CoreMessages.FindingKvMaterialPointer.CurrentValue));
                    continue;
                }

                live.Add((subject, recordId.Value, () => VerifyKvMaterialAsync(ns, keys, container, v, recordId, logger, ct)));
            }
        }

        int transitVersions = 0;
        foreach (TransitKeyDocument document in transitKeys)
        {
            transitVersions += document.Versions.Count;
            foreach (TransitStoredVersion v in document.Versions)
            {
                referenced.Add(v.RecordId);
                if (document.Deleted || v.Destroyed)
                {
                    continue;
                }

                string subject = MetadataLayout.TransitKeyKey(ns.Id, MetadataLayout.TransitNameHash(keys, document.Mount, document.Name), document.Generation).Key
                    + string.Create(CultureInfo.InvariantCulture, $"#v{v.Version}");
                if (!MaterialRecordId.TryParse(v.RecordId, out MaterialRecordId recordId))
                {
                    findings.Add(Error("MATERIAL_POINTER", subject, CoreMessages.FindingTransitMaterialPointer.CurrentValue));
                    continue;
                }

                live.Add((subject, recordId.Value, () => VerifyTransitMaterialAsync(ns, keys, document, v, recordId, logger, ct)));
            }
        }

        logger.LogCheckMaterialListed(ns.Id.Value, listed.Count, live.Count);
        int verified = 0;
        foreach ((string subject, string recordId, Func<Task> verify) in live)
        {
            if (!listed.TryGetValue(recordId, out MaterialRecordInfo? info))
            {
                findings.Add(Error("MATERIAL_MISSING", subject, CoreMessages.FindingMaterialMissing.CurrentValue));
                continue;
            }

            if (info.IsDestroyed || info.IsPendingDeletion)
            {
                findings.Add(Error("MATERIAL_DELETED", subject, CoreMessages.FindingMaterialDeleted.CurrentValue));
                continue;
            }

            if (deep)
            {
                try
                {
                    await verify().ConfigureAwait(false);
                    verified++;
                }
                catch (GatewayException ex)
                {
                    findings.Add(Error("MATERIAL_INTEGRITY", subject, ex.Message));
                }
            }
        }

        if (deep)
        {
            logger.LogCheckMaterialVerified(ns.Id.Value, verified);
        }

        foreach (MaterialRecordInfo info in listed.Values.Where(i => !i.IsDestroyed && !i.IsPendingDeletion && !referenced.Contains(i.Id.Value)))
        {
            findings.Add(Warning("MATERIAL_ORPHANED", info.Id.Value, CoreMessages.FindingMaterialOrphaned.CurrentValue));
        }

        // Tagged as destroyed, referenced by nothing and never scheduled for deletion: a record that a failed write left
        // and whose purge failed. A Destroy keeps its record referenced until the retirement has requested the deletion,
        // so nothing else is in this state. LeftoverSweep deletes these records.
        foreach (MaterialRecordInfo info in listed.Values.Where(i => i.IsDestroyed && !i.IsPendingDeletion && !referenced.Contains(i.Id.Value)))
        {
            findings.Add(Warning(LeftoverSweep.FindingCode, info.Id.Value, CoreMessages.FindingMaterialLeftover.CurrentValue));
        }

        return new ConsistencyReport
        {
            Namespace = ns.Id,
            Deep = deep,
            RootKeyCheck = keys.CheckValue,
            Objects = objects.Values.GroupBy(o => o.Status.ToString(), StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal),
            RecoveredObjects = objects.Values.Count(o => o.Recovered),
            NameEntries = names.Count,
            KvContainers = containers.Count,
            KvVersions = versions,
            TransitKeys = transitKeys.Count,
            TransitVersions = transitVersions,
            MaterialRecords = listed.Count,
            MaterialVerified = verified,
            Findings = [.. findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Code, StringComparer.Ordinal).ThenBy(f => f.Subject, StringComparer.Ordinal)],
        };
    }

    private static async Task<List<MetaEntry>> ReadAllAsync(GatewayNamespace ns, CancellationToken ct)
    {
        List<MetaEntry> all = [];
        string? after = null;
        MetaFilter everything = new(string.Empty, new Dictionary<string, string>(StringComparer.Ordinal));
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ns.Metadata.QueryAsync(new MetaPartition(ns.Id), everything, new MetaPage(after, PageSize), ct).ConfigureAwait(false))
            {
                count++;
                after = entry.Key.Key;
                all.Add(entry);
            }

            if (count < PageSize)
            {
                return all;
            }
        }
    }

    private static bool TryVerify<T>(NamespaceKeys keys, MetaEntry entry, List<ConsistencyFinding> findings, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out T? document)
        where T : class
    {
        try
        {
            document = SignedDocuments.Verify<T>(keys, entry.Key, entry.Document.Body);
            return true;
        }
        catch (GatewayException ex)
        {
            findings.Add(Error("DOCUMENT_INTEGRITY", entry.Key.Key, ex.Message));
            document = null;
            return false;
        }
    }

    private static void CheckObjectDocument(NamespaceKeys keys, GatewayNamespace ns, MetaEntry entry, ManagedObject obj, List<ConsistencyFinding> findings)
    {
        if (entry.Key != MetadataLayout.ObjectKey(ns.Id, obj.Uid))
        {
            findings.Add(Error("KEY_MISMATCH", entry.Key.Key, CoreMessages.FindingObjectKeyMismatch.CurrentValue));
        }

        if (!SameIndex(MetadataLayout.ObjectIndex(keys, obj), entry.Document.Index))
        {
            findings.Add(Error("INDEX_MISMATCH", entry.Key.Key, CoreMessages.FindingObjectIndexMismatch.CurrentValue));
        }
    }

    private static void CheckKvDocument(NamespaceKeys keys, GatewayNamespace ns, MetaEntry entry, KvContainer container, List<ConsistencyFinding> findings)
    {
        MetaKey expected = MetadataLayout.KvContainerKey(ns.Id, MetadataLayout.KvPathHash(keys, container.Mount, container.Path), container.Generation);
        if (entry.Key != expected)
        {
            findings.Add(Error("KEY_MISMATCH", entry.Key.Key, CoreMessages.FindingKvKeyMismatch.CurrentValue));
        }

        if (!SameIndex(MetadataLayout.KvIndex(keys, container), entry.Document.Index))
        {
            findings.Add(Error("INDEX_MISMATCH", entry.Key.Key, CoreMessages.FindingKvIndexMismatch.CurrentValue));
        }

        if (container.Versions.Select(v => v.Version).Distinct().Count() != container.Versions.Count || container.Versions.Any(v => v.Version > container.CurrentVersion))
        {
            findings.Add(Error("KV_VERSIONS", entry.Key.Key, CoreMessages.FindingKvVersions.CurrentValue));
        }
    }

    private static void CheckTransitDocument(NamespaceKeys keys, GatewayNamespace ns, MetaEntry entry, TransitKeyDocument document, List<ConsistencyFinding> findings)
    {
        MetaKey expected = MetadataLayout.TransitKeyKey(ns.Id, MetadataLayout.TransitNameHash(keys, document.Mount, document.Name), document.Generation);
        if (entry.Key != expected)
        {
            findings.Add(Error("KEY_MISMATCH", entry.Key.Key, CoreMessages.FindingTransitKeyMismatch.CurrentValue));
        }

        if (!SameIndex(MetadataLayout.TransitIndex(keys, document), entry.Document.Index))
        {
            findings.Add(Error("INDEX_MISMATCH", entry.Key.Key, CoreMessages.FindingTransitIndexMismatch.CurrentValue));
        }

        if (document.Versions.Select(v => v.Version).Distinct().Count() != document.Versions.Count || document.Versions.Any(v => v.Version > document.LatestVersion))
        {
            findings.Add(Error("TRANSIT_VERSIONS", entry.Key.Key, CoreMessages.FindingTransitVersions.CurrentValue));
        }
    }

    private static bool SameIndex(Dictionary<string, string> expected, IReadOnlyDictionary<string, string> actual)
        => expected.Count == actual.Count && expected.All(p => actual.TryGetValue(p.Key, out string? v) && string.Equals(v, p.Value, StringComparison.Ordinal));

    private static async Task VerifyObjectMaterialAsync(GatewayNamespace ns, NamespaceKeys keys, ManagedObject obj, MaterialRecordId recordId, ILogger logger, CancellationToken ct)
    {
        ProtectedRecord record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), recordId, ct).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.MaterialRecordUnreadable.GetValue(c)));
        EnvelopeHeader expected = new(ns.Id.Value, obj.Uid, recordId.Value, obj.Kind, obj.Algorithm, obj.MaterialLength);
        (_, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected, ns.Protector, logger, ct).ConfigureAwait(false);
        using (material)
        {
            if (!CryptographicOperations.FixedTimeEquals(MetadataLayout.MaterialMac(keys, obj.Uid, material.Span), Convert.FromBase64String(obj.MaterialMac!)))
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.MaterialMacMismatch.GetValue(c)));
            }
        }
    }

    private static async Task VerifyKvMaterialAsync(
        GatewayNamespace ns, NamespaceKeys keys, KvContainer container, KvStoredVersion v, MaterialRecordId recordId, ILogger logger, CancellationToken ct)
    {
        ProtectedRecord record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), recordId, ct).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.MaterialRecordUnreadable.GetValue(c)));
        EnvelopeHeader expected = new(ns.Id.Value, v.Uid, recordId.Value, ManagedObjectKind.KvSecretVersion, string.Empty, v.Length);
        (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected, ns.Protector, logger, ct).ConfigureAwait(false);
        using (material)
        {
            if (!CryptographicOperations.FixedTimeEquals(MetadataLayout.MaterialMac(keys, v.Uid, material.Span), Convert.FromBase64String(v.MaterialMac))
                || descriptor.KvVersion != v.Version || !string.Equals(descriptor.KvPath, container.Path, StringComparison.Ordinal)
                || !string.Equals(descriptor.KvMount, container.Mount, StringComparison.Ordinal))
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.KvMaterialMismatch.GetValue(c)));
            }
        }
    }

    private static async Task VerifyTransitMaterialAsync(
        GatewayNamespace ns, NamespaceKeys keys, TransitKeyDocument document, TransitStoredVersion v, MaterialRecordId recordId, ILogger logger, CancellationToken ct)
    {
        ProtectedRecord record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), recordId, ct).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.MaterialRecordUnreadable.GetValue(c)));
        EnvelopeHeader expected = new(ns.Id.Value, v.Uid, recordId.Value, ManagedObjectKind.TransitKeyVersion, string.Empty, v.Length);
        (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, expected, ns.Protector, logger, ct).ConfigureAwait(false);
        using (material)
        {
            if (!CryptographicOperations.FixedTimeEquals(MetadataLayout.MaterialMac(keys, v.Uid, material.Span), Convert.FromBase64String(v.MaterialMac))
                || descriptor.TransitVersion != v.Version || !string.Equals(descriptor.TransitKey, document.Name, StringComparison.Ordinal)
                || !string.Equals(descriptor.TransitMount, document.Mount, StringComparison.Ordinal))
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.TransitVersionIntegrityFailed.GetValue(c)));
            }
        }
    }

    private static ConsistencyFinding Error(string code, string subject, string message) => new(FindingSeverity.Error, code, subject, message);

    private static ConsistencyFinding Warning(string code, string subject, string message) => new(FindingSeverity.Warning, code, subject, message);
}
