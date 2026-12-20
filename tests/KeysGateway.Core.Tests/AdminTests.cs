using System.Runtime.CompilerServices;
using System.Text;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>The offline consistency check and the metadata rebuild.</summary>
public sealed class AdminTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_healthy_namespace_has_no_findings_and_deep_verifies_every_live_record()
    {
        using Env env = new();
        await env.PopulateAsync();

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: true, Ct);
        Assert.Empty(report.Findings);
        Assert.Equal(4, report.Objects["Committed"]);
        Assert.Equal(2, report.KvContainers);
        Assert.Equal(3, report.KvVersions);
        Assert.Equal(6, report.MaterialVerified); // 3 live objects + 3 KV versions; the destroyed object is not live
        Assert.Equal(0, report.RecoveredObjects);
    }

    [Fact]
    public async Task An_empty_namespace_is_reported_as_such()
    {
        using Env env = new();
        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct);
        Assert.Equal("EMPTY", Assert.Single(report.Findings).Code);
        Assert.Equal(0, report.Errors);
    }

    [Fact]
    public async Task Tampered_documents_indexes_and_material_links_are_found()
    {
        using Env env = new();
        ManagedObject a = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("a"), Ct);
        ManagedObject b = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("b", 0x11), Ct);
        ManagedObject c = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("c", 0x22), Ct);

        // a: one flipped byte in the signed body.
        MetaKey keyA = MetadataLayout.ObjectKey(env.Id, a.Uid);
        MetaEntry entryA = (await env.Fixture.Metadata.GetAsync(keyA, Ct))!;
        byte[] body = entryA.Document.Body.ToArray();
        body[10] ^= 1;
        await env.Fixture.Metadata.TryReplaceAsync(keyA, entryA.Document with { Body = body }, entryA.ETag, Ct);

        // b: the stored index no longer matches the document.
        MetaKey keyB = MetadataLayout.ObjectKey(env.Id, b.Uid);
        MetaEntry entryB = (await env.Fixture.Metadata.GetAsync(keyB, Ct))!;
        Dictionary<string, string> index = new(entryB.Document.Index, StringComparer.Ordinal) { ["state"] = "Active" };
        await env.Fixture.Metadata.TryReplaceAsync(keyB, entryB.Document with { Index = index }, entryB.ETag, Ct);

        // c: its material is scheduled for purge behind the metadata's back; plus one unreferenced record.
        Assert.True(MaterialRecordId.TryParse(c.MaterialRecordId, out MaterialRecordId cRecord));
        await env.Fixture.Material.ScheduleDeletionAsync(new MaterialPartition(env.Id), cRecord, DeletionMode.Purge, Ct);
        await env.Fixture.Material.PutAsync(new MaterialPartition(env.Id), MaterialRecordId.New(), new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct);

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct);
        Assert.Contains(report.Findings, f => f is { Code: "DOCUMENT_INTEGRITY", Severity: FindingSeverity.Error } && f.Subject == keyA.Key);
        Assert.Contains(report.Findings, f => f is { Code: "NAME_DANGLING" }); // a's name entry now points at an unreadable object
        Assert.Contains(report.Findings, f => f is { Code: "INDEX_MISMATCH" } && f.Subject == keyB.Key);
        Assert.Contains(report.Findings, f => f.Code is "MATERIAL_DELETED" or "MATERIAL_MISSING");
        Assert.Contains(report.Findings, f => f is { Code: "MATERIAL_ORPHANED", Severity: FindingSeverity.Warning });
        Assert.Equal(FindingSeverity.Error, report.Findings[0].Severity); // errors first
    }

    [Fact]
    public async Task Deep_check_finds_material_that_does_not_match_its_metadata()
    {
        TamperingMaterialStore tampering = new(new InMemoryMaterialStore());
        using Env env = new(material: tampering);
        ManagedObject obj = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("k"), Ct);
        tampering.Corrupt.Add(obj.MaterialRecordId!);

        Assert.Empty((await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct)).Findings);
        ConsistencyReport deep = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: true, Ct);
        Assert.Equal("MATERIAL_INTEGRITY", Assert.Single(deep.Findings).Code);
    }

    [Fact]
    public async Task Rebuild_restores_objects_names_and_kv_versions_but_never_destroyed_keys()
    {
        using Env env = new();
        (ManagedObject named, ManagedObject destroyed) = await env.PopulateAsync();

        // Lose the metadata store; rebuild into an empty one from the same material store and KEK.
        InMemoryMetadataStore rebuiltStore = new();
        GatewayNamespace target = env.Namespace with { Metadata = rebuiltStore };
        MetadataRebuilder rebuilder = new(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero };
        RebuildReport report = await rebuilder.RebuildAsync(target, Ct);

        Assert.Equal(2, report.ListingPasses);
        Assert.Empty(report.FailedVerification);
        Assert.Empty(report.Conflicts);
        Assert.Equal(3, report.Objects.Count);
        Assert.DoesNotContain(report.Objects, o => o.Uid == destroyed.Uid);
        Assert.Single(report.SkippedDestroyed.Concat(report.SkippedPendingDeletion));
        Assert.Equal(2, report.KvSecrets.Count);
        Assert.Equal([1, 2], report.KvSecrets.Single(s => s.Path == "app/db").Versions);

        // The rebuilt namespace works through the normal services: same identifiers, names and bytes.
        NamespaceRegistry registry = new([target]);
        using ManagedObjectService service = new(registry, env.Fixture.Clock, NullLogger<ManagedObjectService>.Instance);
        LocateResult located = await service.LocateAsync(env.Admin, new LocateQuery { Name = "named" }, Ct);
        Assert.Equal(named.Uid, Assert.Single(located.Ids).Value);
        using (ManagedObjectWithMaterial got = await service.GetAsync(env.Admin, named.Uid, Ct))
        {
            Assert.True(got.Material.Span.SequenceEqual(Enumerable.Repeat((byte)0x5A, 32).ToArray()));
            Assert.True(got.Metadata.Recovered);
            Assert.Equal(ObjectState.PreActive, got.Metadata.State); // Activate happened after creation: not recoverable
        }

        await Assert.ThrowsAsync<GatewayException>(() => service.GetMetadataAsync(env.Admin, destroyed.Uid, Ct));

        using KvService kv = new(registry, env.Fixture.Clock, NullLogger<KvService>.Instance);
        using (KvReadResult? v1 = await kv.ReadAsync(env.Admin, env.Mount, "app/db", 1, Ct))
        {
            Assert.Equal("v1", Encoding.UTF8.GetString(v1!.Data!.Span));
        }

        using (KvReadResult? latest = await kv.ReadAsync(env.Admin, env.Mount, "app/db", null, Ct))
        {
            Assert.Equal("v2", Encoding.UTF8.GetString(latest!.Data!.Span));
        }

        Assert.Equal(["db"], await kv.ListAsync(env.Admin, env.Mount, "app", Ct));

        // The rebuilt store passes the consistency check, and every object is flagged for review.
        ConsistencyReport check = await MetadataConsistencyChecker.CheckAsync(target, deep: true, Ct);
        Assert.Equal(0, check.Errors);
        Assert.Equal(3, check.RecoveredObjects);
    }

    [Fact]
    public async Task Rebuild_refuses_a_target_that_is_not_empty()
    {
        using Env env = new();
        await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("x"), Ct);
        MetadataRebuilder rebuilder = new(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero };
        await Assert.ThrowsAsync<InvalidOperationException>(() => rebuilder.RebuildAsync(env.Namespace, Ct));
    }

    [Fact]
    public async Task Rebuild_skips_tampered_records_and_gives_a_contested_name_to_the_newest_object()
    {
        TamperingMaterialStore tampering = new(new InMemoryMaterialStore());
        using Env env = new(material: tampering);
        ManagedObject old = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("shared", 0x01), Ct);
        await env.Fixture.Service.UpdateAttributesAsync(env.Admin, old.Uid, o => o with { Names = [] }, Ct); // frees the name
        env.Fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        ManagedObject newer = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("shared", 0x02), Ct);
        ManagedObject broken = await env.Fixture.Service.RegisterAsync(env.Admin, ServiceFixture.AesKey("broken", 0x03), Ct);
        tampering.Corrupt.Add(broken.MaterialRecordId!);

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal(broken.MaterialRecordId, Assert.Single(report.FailedVerification).Subject);
        Assert.Equal(old.Uid, Assert.Single(report.Conflicts).Subject);
        Assert.Equal(["shared"], report.Objects.Single(o => o.Uid == newer.Uid).Names);
        Assert.Empty(report.Objects.Single(o => o.Uid == old.Uid).Names);

        using ManagedObjectService service = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<ManagedObjectService>.Instance);
        Assert.Equal(newer.Uid, Assert.Single((await service.LocateAsync(env.Admin, new LocateQuery { Name = "shared" }, Ct)).Ids).Value);
    }

    [Fact]
    public async Task Check_CountsTransitRecordsAsReferenced()
    {
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders", rotations: 1);
        await env.CreateTransitKeyAsync(transit, "gone", deletionAllowed: true);
        await transit.DeleteKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "gone", Ct);

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: true, Ct);

        Assert.Empty(report.Findings);
        Assert.Equal(2, report.TransitKeys);
        Assert.Equal(3, report.TransitVersions);
        Assert.Equal(3, report.MaterialRecords);
        Assert.Equal(2, report.MaterialVerified); // the deleted key's version is not live
    }

    [Fact]
    public async Task Check_ReportsMissingTransitRecord()
    {
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders", rotations: 1);
        MaterialRecordInfo first = (await env.RecordsAsync())[0];
        await env.Fixture.Material.ScheduleDeletionAsync(new MaterialPartition(env.Id), first.Id, DeletionMode.Purge, Ct);

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct);

        ConsistencyFinding missing = Assert.Single(report.Findings);
        Assert.Equal("MATERIAL_MISSING", missing.Code);
        Assert.Equal(FindingSeverity.Error, missing.Severity);
        Assert.StartsWith(MetadataLayout.TransitPrefix, missing.Subject, StringComparison.Ordinal);
        Assert.Matches("#v[12]$", missing.Subject);
    }

    [Fact]
    public async Task Rebuild_RestoresTransitKey()
    {
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders", rotations: 1, deletionAllowed: true);
        await transit.ConfigureKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 1, MinEncryptionVersion = 2 }, Ct);
        string ciphertext;
        using (KeyMaterial plaintext = KeyMaterial.CopyFrom(Encoding.UTF8.GetBytes("payload")))
        {
            TransitItemResult encrypted = Assert.Single(await transit.EncryptAsync(
                env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Plaintext = plaintext, KeyVersion = 2 }], null, Ct));
            ciphertext = encrypted.Ciphertext!;
        }

        await env.CreateTransitKeyAsync(transit, "gone", deletionAllowed: true);
        await transit.DeleteKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "gone", Ct);

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        CollectingLoggerFactory.LogEntry restored = Assert.Single(logs.Entries, e => e.EventId == 1598);
        Assert.Equal(LogLevel.Information, restored.Level);
        Assert.Contains("orders", restored.Message, StringComparison.Ordinal);
        Assert.Contains("mount transit", restored.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry[] chosen = [.. logs.Entries.Where(e => e.EventId == 1599)];
        Assert.Equal(2, chosen.Length); // one per version
        Assert.All(chosen, e => Assert.Equal(LogLevel.Debug, e.Level));
        Assert.All(chosen, e => Assert.Contains("transit/orders", e.Message, StringComparison.Ordinal));

        Assert.Empty(report.FailedVerification);
        Assert.Empty(report.Conflicts);
        Assert.Empty(report.Objects); // not as KMIP objects
        Assert.Single(report.SkippedDestroyed.Concat(report.SkippedPendingDeletion)); // the deleted key stays deleted
        RecoveredTransitKey recovered = Assert.Single(report.TransitKeys);
        Assert.Equal("transit", recovered.Mount);
        Assert.Equal("orders", recovered.Name);
        Assert.Equal([1, 2], recovered.Versions);

        using TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        TransitKeyInfo? info = await rebuilt.ReadKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct);
        Assert.NotNull(info);
        Assert.Equal("aes256-gcm96", info.Type);
        Assert.Equal(2, info.LatestVersion);
        Assert.Equal([1, 2], info.Versions.Select(v => v.Version));
        Assert.Equal(0, info.MinEncryptionVersion); // settings are not recoverable: defaults
        Assert.False(info.DeletionAllowed);
        Assert.Null(await rebuilt.ReadKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "gone", Ct));
        Assert.Equal(["orders"], await rebuilt.ListKeysAsync(env.TransitAdmin, env.Fixture.TransitMount, Ct));

        TransitItemResult decrypted = Assert.Single(await rebuilt.DecryptAsync(
            env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct));
        Assert.Equal("payload", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
        decrypted.Plaintext.Dispose();

        ConsistencyReport check = await MetadataConsistencyChecker.CheckAsync(target, deep: true, Ct);
        Assert.Equal(0, check.Errors);
        Assert.Equal(1, check.TransitKeys);
    }

    [Fact]
    public async Task Rebuild_RestoresTheLiveGenerationOfATransitKey_NotTheUnretiredRecordsOfADeletedOne()
    {
        // The deleted key's records were never retired (the store ignores the retirement), so both generations' records
        // are in the material store, and version 1 exists in both.
        using Env env = new(new NonRetiringMaterialStore(new InMemoryMaterialStore()));
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders", rotations: 2, deletionAllowed: true);
        await transit.DeleteKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct);
        await env.CreateTransitKeyAsync(transit, "orders");
        string ciphertext = await EncryptAsync(transit, env, "payload");

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        RecoveredTransitKey recovered = Assert.Single(report.TransitKeys);
        Assert.Equal([1], recovered.Versions);
        RebuildIssue older = Assert.Single(report.Conflicts);
        Assert.Equal("transit/orders@g1", older.Subject);
        CollectingLoggerFactory.LogEntry skipped = Assert.Single(logs.Entries, e => e.EventId == 1589);
        Assert.Equal(LogLevel.Debug, skipped.Level);
        Assert.Contains("generation 2", skipped.Message, StringComparison.Ordinal);
        Assert.Contains("3 records of earlier generations", skipped.Message, StringComparison.Ordinal);

        using TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        TransitItemResult decrypted = Assert.Single(await rebuilt.DecryptAsync(
            env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct));
        Assert.Equal("payload", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
        decrypted.Plaintext.Dispose();

        // The earlier generation's records are left to the operator as orphans, as after any rebuild.
        ConsistencyReport check = await MetadataConsistencyChecker.CheckAsync(target, deep: true, Ct);
        Assert.Equal(0, check.Errors);
        Assert.Equal(3, check.Findings.Count(f => f.Code == "MATERIAL_ORPHANED"));

        // The rebuilt key keeps its generation, so versions added after the rebuild are restored by a later rebuild.
        await rebuilt.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct);
        GatewayNamespace again = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        RebuildReport second = await new MetadataRebuilder(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(again, Ct);
        Assert.Equal([1, 2], Assert.Single(second.TransitKeys).Versions);
    }

    [Fact]
    public async Task Rebuild_KeepsTheNewestRecordOfATransitVersion_WhichIsTheOneARetryCommitted()
    {
        // A rotation stores the new version's record and then fails to write the key document; its record cannot be
        // purged (the store ignores deletions). The retry stores a second record for the same version and commits it.
        // Keeping the earliest record restored the leftover, and the ciphertext under the version stopped decrypting.
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(new NonRetiringMaterialStore(new InMemoryMaterialStore()), metadata);
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders");
        metadata.OnFailure = () => env.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        metadata.FailNextReplace();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => transit.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct));
        Assert.Equal(2, (await transit.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct)).LatestVersion);
        string ciphertext = await EncryptAsync(transit, env, "payload");
        Assert.StartsWith("vault:v2:", ciphertext, StringComparison.Ordinal);
        Assert.Equal(3, await CountRecordsAsync(env.Namespace)); // version 1, the leftover and the committed version 2

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal("transit/orders#v2", Assert.Single(report.Conflicts).Subject);
        RebuildDecision decision = Assert.Single(report.Decisions, d => d.Subject == "transit/orders#v2");
        Assert.Equal("newest-record", decision.Rule);
        Assert.Equal(2, decision.Candidates.Count);
        Assert.Contains(logs.Entries, e => e.EventId == 1370 && e.Level == LogLevel.Warning && e.Message.Contains("newest-record", StringComparison.Ordinal));

        using TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        TransitItemResult decrypted = Assert.Single(await rebuilt.DecryptAsync(
            env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct));
        Assert.Equal("payload", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
        decrypted.Plaintext.Dispose();
    }

    [Fact]
    public async Task Rebuild_KeepsTheNewestRecordOfAKvVersion_WhichIsTheOneARetryCommitted()
    {
        // As for Transit: a KV write stores its record, the write of the version list fails, the record cannot be purged,
        // and the retry stores a second record for the same version and commits it.
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(new NonRetiringMaterialStore(new InMemoryMaterialStore()), metadata);
        await env.Kv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"one\"}"), null, Ct);
        metadata.OnFailure = () => env.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        metadata.FailNextReplace();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"lost\"}"), null, Ct));
        Assert.Equal(2, (await env.Kv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"two\"}"), null, Ct)).Version);
        Assert.Equal(3, await CountRecordsAsync(env.Namespace));

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal("secret/app/db#v2", Assert.Single(report.Conflicts).Subject);
        RebuildDecision decision = Assert.Single(report.Decisions, d => d.Subject == "secret/app/db#v2");
        Assert.Equal("newest-record", decision.Rule);
        using KvService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<KvService>.Instance);
        using KvReadResult? read = await rebuilt.ReadAsync(env.Admin, env.Mount, "app/db", 2, Ct);
        Assert.Equal("{\"v\":\"two\"}", Encoding.UTF8.GetString(read!.Data!.Span));
    }

    [Fact]
    public async Task Rebuild_ReportsEveryTransitKeyWhoseMinimumDecryptionVersionWasReset()
    {
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders");
        string retired = await EncryptAsync(transit, env, "old");
        await transit.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct);
        await transit.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct);
        await transit.ConfigureKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 3 }, Ct);
        await env.CreateTransitKeyAsync(transit, "single"); // one version: nothing to retire, so no warning

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal(2, report.TransitKeys.Count);
        RebuildIssue warning = Assert.Single(report.Warnings);
        Assert.Equal("transit/orders", warning.Subject);
        Assert.Contains("min_decryption_version", warning.Reason, StringComparison.Ordinal);
        Assert.Contains("3 versions", warning.Reason, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry logged = Assert.Single(logs.Entries, e => e.EventId == 1605);
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Contains("transit/orders", logged.Message, StringComparison.Ordinal);
        Assert.Contains("min_decryption_version", logged.Message, StringComparison.Ordinal);
        Assert.Contains("3 versions", logged.Message, StringComparison.Ordinal);

        // What the warning is about: the retired version decrypts again after the rebuild.
        using TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        Assert.Equal(1, (await rebuilt.ReadKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct))!.MinDecryptionVersion);
        TransitItemResult decrypted = Assert.Single(await rebuilt.DecryptAsync(
            env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Ciphertext = retired }], Ct));
        Assert.Equal("old", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
        decrypted.Plaintext.Dispose();
    }

    [Fact]
    public async Task Rebuild_RefusesVersionsAndGenerationsTheServicesNeverWrite()
    {
        // A descriptor with a generation near int.MaxValue made the rebuild write that many ended generations and drop
        // the real versions; a version of int.MaxValue made the next write or rotation overflow.
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders");
        await env.Kv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"one\"}"), null, Ct);
        string[] forged =
        [
            await PutTransitRecordAsync(env, version: 2, generation: int.MaxValue),
            await PutTransitRecordAsync(env, version: 2, generation: 0),
            await PutTransitRecordAsync(env, version: int.MaxValue, generation: 1),
            await PutKvRecordAsync(env, version: int.MaxValue),
        ];

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        using CollectingLoggerFactory logs = new();
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal(forged.Order(StringComparer.Ordinal), report.FailedVerification.Select(f => f.Subject).Order(StringComparer.Ordinal));
        Assert.Contains(report.FailedVerification, f => f.Reason.Contains("generation 2147483647", StringComparison.Ordinal) && f.Reason.Contains("536870912", StringComparison.Ordinal));
        Assert.Contains(report.FailedVerification, f => f.Reason.Contains("generation 0", StringComparison.Ordinal));
        Assert.Contains(report.FailedVerification, f => f.Reason.Contains("Transit", StringComparison.Ordinal) && f.Reason.Contains("version 2147483647", StringComparison.Ordinal) && f.Reason.Contains("1000", StringComparison.Ordinal));
        Assert.Contains(report.FailedVerification, f => f.Reason.Contains("KV", StringComparison.Ordinal) && f.Reason.Contains("version 2147483647", StringComparison.Ordinal));
        Assert.All(forged, id => Assert.Contains(logs.Entries, e => e.EventId == 1204 && e.Level == LogLevel.Warning && e.Message.Contains(id, StringComparison.Ordinal)));
        Assert.Equal([1], Assert.Single(report.TransitKeys).Versions);
        Assert.Equal([1], Assert.Single(report.KvSecrets).Versions);

        using TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        Assert.Equal(2, (await rebuilt.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct)).LatestVersion);
    }

    [Fact]
    public async Task Rebuild_AcceptsTheHighestVersions_AndTheServicesThenRefuseToGoBeyondThem()
    {
        // A rebuild restores only the versions it finds, so a Transit key can have fewer versions than its latest version
        // number: rotation stops at the highest version number too. A KV secret stops at its highest version number.
        using Env env = new();
        using TransitService transit = env.NewTransit();
        await env.CreateTransitKeyAsync(transit, "orders");
        await env.Kv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"one\"}"), null, Ct);
        await PutTransitRecordAsync(env, version: TransitService.DefaultMaxVersions, generation: 1);
        await PutKvRecordAsync(env, version: KvService.MaxVersionNumber);

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);
        Assert.Empty(report.FailedVerification);
        Assert.Equal([1, TransitService.DefaultMaxVersions], Assert.Single(report.TransitKeys).Versions);
        Assert.Equal([1, KvService.MaxVersionNumber], Assert.Single(report.KvSecrets).Versions);

        using TransitService rebuiltTransit = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance);
        GatewayException rotate = await Assert.ThrowsAsync<GatewayException>(() => rebuiltTransit.RotateKeyAsync(env.TransitAdmin, env.Fixture.TransitMount, "orders", Ct));
        Assert.Equal(GatewayError.InvalidRequest, rotate.Error);
        using KvService rebuiltKv = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<KvService>.Instance);
        GatewayException write = await Assert.ThrowsAsync<GatewayException>(() => rebuiltKv.WriteAsync(env.Admin, env.Mount, "app/db", Encoding.UTF8.GetBytes("{}"), null, Ct));
        Assert.Equal(GatewayError.InvalidRequest, write.Error);
    }

    // Stores a Transit key version record of "orders" with the given descriptor values, as only someone who can encrypt
    // under the KEK (or a bug) could.
    private static Task<string> PutTransitRecordAsync(Env env, int version, int generation)
        => PutRecordAsync(env, ManagedObjectKind.TransitKeyVersion, 64, new SealedDescriptor
        {
            Created = env.Fixture.Clock.GetUtcNow(),
            InitialState = ObjectState.Active,
            TransitMount = env.Fixture.TransitMount.Path,
            TransitKey = "orders",
            TransitVersion = version,
            TransitGeneration = generation,
            TransitKeyType = "aes256-gcm96",
        });

    private static Task<string> PutKvRecordAsync(Env env, int version)
        => PutRecordAsync(env, ManagedObjectKind.KvSecretVersion, 2, new SealedDescriptor
        {
            Created = env.Fixture.Clock.GetUtcNow(),
            InitialState = ObjectState.Active,
            KvMount = env.Mount.Path,
            KvPath = "app/db",
            KvVersion = version,
        });

    private static async Task<string> PutRecordAsync(Env env, ManagedObjectKind kind, int length, SealedDescriptor descriptor)
    {
        using KeyMaterial material = KeyMaterial.Create(length, s => s.Fill(0x41));
        MaterialRecordId recordId = MaterialRecordId.New();
        EnvelopeHeader header = new(env.Id.Value, ObjectId.New().Value, recordId.Value, kind, string.Empty, length);
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(header, descriptor, material.Memory, env.Fixture.Protector, Ct);
        await env.Namespace.Material.PutAsync(new MaterialPartition(env.Id), recordId, record, Ct);
        return recordId.Value;
    }

    private static async Task<int> CountRecordsAsync(GatewayNamespace ns)
    {
        int count = 0;
        await foreach (MaterialRecordInfo _ in ns.Material.ListAsync(new MaterialPartition(ns.Id), Ct))
        {
            count++;
        }

        return count;
    }

    private static async Task<string> EncryptAsync(TransitService transit, Env env, string text)
    {
        using KeyMaterial plaintext = KeyMaterial.CopyFrom(Encoding.UTF8.GetBytes(text));
        TransitItemResult encrypted = Assert.Single(await transit.EncryptAsync(
            env.TransitAdmin, env.Fixture.TransitMount, "orders", [new TransitItem { Plaintext = plaintext }], null, Ct));
        return encrypted.Ciphertext!;
    }

    private sealed class Env : IDisposable
    {
        public Env(IMaterialStore? material = null, IMetadataStore? metadata = null)
        {
            Fixture = new ServiceFixture(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = new DestroyPolicy(DestroyMode.Immediate, 0, 7) }, metadata, material);
            Kv = new KvService(Fixture.Registry, Fixture.Clock, NullLogger<KvService>.Instance);
            Mount = new KvMount("secret", Fixture.Namespace, KvWritePolicy.Versioned);
            Admin = new GatewayPrincipal("admin", Fixture.Namespace, All, "test");
        }

        public ServiceFixture Fixture { get; }

        public KvService Kv { get; }

        public KvMount Mount { get; }

        public GatewayPrincipal Admin { get; }

        public NamespaceId Id => Fixture.Namespace;

        public GatewayNamespace Namespace => Fixture.Registry.GetNamespace(Fixture.Namespace);

        public GatewayPrincipal TransitAdmin => Admin with
        {
            Permissions = GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy,
        };

        public TransitService NewTransit() => new(Fixture.Registry, Fixture.Clock, NullLogger<TransitService>.Instance);

        public async Task CreateTransitKeyAsync(TransitService transit, string name, int rotations = 0, bool deletionAllowed = false)
        {
            Assert.True(await transit.CreateKeyAsync(TransitAdmin, Fixture.TransitMount, name, new TransitKeySettings(), Ct));
            for (int i = 0; i < rotations; i++)
            {
                await transit.RotateKeyAsync(TransitAdmin, Fixture.TransitMount, name, Ct);
            }

            if (deletionAllowed)
            {
                await transit.ConfigureKeyAsync(TransitAdmin, Fixture.TransitMount, name, new TransitKeyConfigChange { DeletionAllowed = true }, Ct);
            }
        }

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> list = [];
            await foreach (MaterialRecordInfo info in Fixture.Material.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                list.Add(info);
            }

            return list;
        }

        // 4 objects (one activated, one destroyed) and 2 KV secrets with 3 versions in all.
        public async Task<(ManagedObject Named, ManagedObject Destroyed)> PopulateAsync()
        {
            ManagedObject named = await Fixture.Service.RegisterAsync(Admin, ServiceFixture.AesKey("named"), Ct);
            await Fixture.Service.ActivateAsync(Admin, named.Uid, Ct);
            await Fixture.Service.RegisterAsync(Admin, ServiceFixture.AesKey(null, 0x33) with { Groups = ["grp"] }, Ct);
            await Fixture.Service.CreateAsync(Admin, new CreateKeyRequest { Algorithm = "AES", LengthBits = 128, Names = ["created"] }, Ct);

            ManagedObject destroyed = await Fixture.Service.RegisterAsync(Admin, ServiceFixture.AesKey("doomed", 0x44), Ct);
            await Fixture.Service.ActivateAsync(Admin, destroyed.Uid, Ct);
            await Fixture.Service.RevokeAsync(Admin, destroyed.Uid, new RevocationRequest(false, 5, null, null), Ct);
            await Fixture.Service.DestroyAsync(Admin, destroyed.Uid, Ct);

            await Kv.WriteAsync(Admin, Mount, "app/db", Encoding.UTF8.GetBytes("v1"), null, Ct);
            await Kv.WriteAsync(Admin, Mount, "app/db", Encoding.UTF8.GetBytes("v2"), null, Ct);
            await Kv.WriteAsync(Admin, Mount, "other", Encoding.UTF8.GetBytes("x"), null, Ct);
            return (named, destroyed);
        }

        public void Dispose()
        {
            Kv.Dispose();
            Fixture.Dispose();
        }
    }

    /// <summary>Ignores the retirement of records (tagging and deletion), as if it had failed every time.</summary>
    private sealed class NonRetiringMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => Task.FromResult<DateTimeOffset?>(null);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => Task.CompletedTask;

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken)
            => inner.ListAsync(partition, cancellationToken);
    }

    /// <summary>Flips the last byte of chosen records on read.</summary>
    private sealed class TamperingMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public HashSet<string> Corrupt { get; } = new(StringComparer.Ordinal);

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public async Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        {
            ProtectedRecord? record = await inner.GetAsync(partition, id, cancellationToken);
            if (record is null || !Corrupt.Contains(id.Value))
            {
                return record;
            }

            byte[] payload = record.Payload.ToArray();
            payload[^1] ^= 0xFF;
            return record with { Payload = payload };
        }

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await foreach (MaterialRecordInfo info in inner.ListAsync(partition, cancellationToken))
            {
                yield return info;
            }
        }
    }
}
