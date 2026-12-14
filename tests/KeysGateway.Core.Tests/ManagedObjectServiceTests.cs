using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Tests;

public sealed class ManagedObjectServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Register_then_get_returns_identical_material()
    {
        using ServiceFixture f = new();
        RegisterRequest request = ServiceFixture.AesKey("pg_tde_key_1", 0x11);
        ManagedObject created = await f.Service.RegisterAsync(f.Client, request, Ct);
        Assert.Equal(ObjectStatus.Committed, created.Status);
        Assert.Equal(ObjectState.PreActive, created.State); // pg_tde never activates; Get must still work

        using ManagedObjectWithMaterial got = await f.Service.GetAsync(f.Client, created.Uid, Ct);
        Assert.True(got.Material.FixedTimeEquals(request.Material.Span));
        Assert.Equal(["pg_tde_key_1"], got.Metadata.Names);
    }

    [Fact]
    public async Task Material_is_byte_identical_from_another_instance_and_after_key_cache_loss()
    {
        using ServiceFixture f = new();
        RegisterRequest request = ServiceFixture.AesKey("k", 0x22, 16);
        ManagedObject created = await f.Service.RegisterAsync(f.Client, request, Ct);
        using ManagedObjectService other = f.NewService();
        using ManagedObjectWithMaterial got = await other.GetAsync(f.Client, created.Uid, Ct);
        Assert.True(got.Material.FixedTimeEquals(request.Material.Span));
    }

    [Fact]
    public async Task Stored_records_never_contain_plaintext_or_names()
    {
        using ServiceFixture f = new();
        byte[] key = Encoding.ASCII.GetBytes("PLAINTEXTKEYMATERIAL0123456789AB");
        RegisterRequest request = ServiceFixture.AesKey("secret-name-xyz") with { Material = KeyMaterial.CopyFrom(key) };
        ManagedObject created = await f.Service.RegisterAsync(f.Client, request, Ct);

        await foreach (MaterialRecordInfo info in f.Material.ListAsync(new MaterialPartition(f.Namespace), Ct))
        {
            ProtectedRecord? record = await f.Material.GetAsync(new MaterialPartition(f.Namespace), info.Id, Ct);
            string text = Encoding.Latin1.GetString(record!.Payload.Span);
            Assert.DoesNotContain("PLAINTEXTKEYMATERIAL", text, StringComparison.Ordinal);
            Assert.DoesNotContain("secret-name-xyz", text, StringComparison.Ordinal);
        }

        await foreach (MetaEntry entry in f.Metadata.QueryAsync(
            new MetaPartition(f.Namespace), new MetaFilter(string.Empty, new Dictionary<string, string>()), new MetaPage(null, 1000), Ct))
        {
            Assert.DoesNotContain("secret-name-xyz", entry.Key.Key, StringComparison.Ordinal);
            Assert.DoesNotContain("PLAINTEXTKEYMATERIAL", Encoding.Latin1.GetString(entry.Document.Body.Span), StringComparison.Ordinal);
        }

        Assert.NotNull(created.MaterialMac);
    }

    [Fact]
    public async Task Duplicate_name_is_rejected_and_the_loser_is_abandoned()
    {
        using ServiceFixture f = new();
        await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("dup"), Ct);
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("dup"), Ct));
        Assert.Equal(GatewayError.DuplicateName, ex.Error);
        LocateResult located = await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "dup" }, Ct);
        Assert.Single(located.Ids);
    }

    [Fact]
    public async Task Concurrent_registrations_of_one_name_from_many_instances_yield_exactly_one_object()
    {
        using ServiceFixture f = new();
        ManagedObjectService[] instances = [.. Enumerable.Range(0, 8).Select(_ => f.NewService())];
        Task<ManagedObject>[] attempts =
        [
            .. Enumerable.Range(0, 40).Select(i => Task.Run(
                () => instances[i % instances.Length].RegisterAsync(f.Client, ServiceFixture.AesKey("race", (byte)i), Ct),
                Ct)),
        ];
        int succeeded = 0, duplicates = 0;
        foreach (Task<ManagedObject> attempt in attempts)
        {
            try
            {
                await attempt;
                succeeded++;
            }
            catch (GatewayException ex) when (ex.Error == GatewayError.DuplicateName)
            {
                duplicates++;
            }
        }

        Assert.Equal(1, succeeded);
        Assert.Equal(39, duplicates);
        Assert.Single((await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "race" }, Ct)).Ids);
        foreach (ManagedObjectService s in instances)
        {
            s.Dispose();
        }
    }

    [Fact]
    public async Task Locate_by_name_kind_and_group_with_paging()
    {
        using ServiceFixture f = new();
        List<string> ids = [];
        for (int i = 0; i < 5; i++)
        {
            RegisterRequest r = ServiceFixture.AesKey("key-" + i) with { Groups = i % 2 == 0 ? ["even"] : ["odd"] };
            ids.Add((await f.Service.RegisterAsync(f.Client, r, Ct)).Uid);
        }

        Assert.Equal(ids[3], (await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "key-3" }, Ct)).Ids.Single().Value);
        Assert.Empty((await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "missing" }, Ct)).Ids);

        LocateResult even = await f.Service.LocateAsync(f.Client, new LocateQuery { Group = "even" }, Ct);
        Assert.Equal(3, even.TotalMatches);
        Assert.Equal(ids.Where((_, i) => i % 2 == 0).Order(StringComparer.Ordinal), even.Ids.Select(i => i.Value));

        LocateResult all = await f.Service.LocateAsync(f.Client, new LocateQuery { Kind = ManagedObjectKind.SymmetricKey }, Ct);
        LocateResult page = await f.Service.LocateAsync(f.Client, new LocateQuery { Kind = ManagedObjectKind.SymmetricKey, Offset = 1, MaxItems = 2 }, Ct);
        Assert.Equal(5, all.TotalMatches);
        Assert.Equal(all.Ids.Skip(1).Take(2), page.Ids);
        Assert.Empty((await f.Service.LocateAsync(f.Client, new LocateQuery { Kind = ManagedObjectKind.SecretData }, Ct)).Ids);
    }

    [Fact]
    public async Task Permissions_are_enforced()
    {
        using ServiceFixture f = new();
        ManagedObject created = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("p"), Ct);
        GatewayPrincipal readOnly = f.Client with { Permissions = GatewayPermissions.ReadMetadata | GatewayPermissions.Locate };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(readOnly, created.Uid, Ct))).Error);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(readOnly, ServiceFixture.AesKey("q"), Ct))).Error);
        _ = await f.Service.GetMetadataAsync(readOnly, created.Uid, Ct);

        GatewayPrincipal otherNamespace = f.Client with { Namespace = NamespaceId.Parse("other") };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(otherNamespace, created.Uid, Ct))).Error);
    }

    [Fact]
    public async Task Unknown_and_malformed_identifiers_are_not_found()
    {
        using ServiceFixture f = new();
        Assert.Equal(GatewayError.ObjectNotFound, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, ObjectId.New().Value, Ct))).Error);
        Assert.Equal(GatewayError.ObjectNotFound, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, "../../etc", Ct))).Error);
    }

    [Fact]
    public async Task Tampered_metadata_is_detected_and_refused()
    {
        using ServiceFixture f = new();
        ManagedObject created = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("t"), Ct);
        MetaKey key = new(new MetaPartition(f.Namespace), "obj:" + created.Uid);
        MetaEntry entry = (await f.Metadata.GetAsync(key, Ct))!;
        byte[] body = entry.Document.Body.ToArray();
        int pos = Encoding.UTF8.GetString(body).IndexOf("PreActive", StringComparison.Ordinal);
        Encoding.UTF8.GetBytes("Active\"\"\"").CopyTo(body, pos); // any change to the signed JSON
        await f.Metadata.TryReplaceAsync(key, entry.Document with { Body = body }, entry.ETag, Ct);

        Assert.Equal(GatewayError.IntegrityFailure, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, created.Uid, Ct))).Error);
    }

    [Fact]
    public async Task Metadata_copied_to_another_key_is_detected()
    {
        using ServiceFixture f = new();
        ManagedObject a = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("a"), Ct);
        ManagedObject b = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("b"), Ct);
        MetaKey keyA = new(new MetaPartition(f.Namespace), "obj:" + a.Uid);
        MetaKey keyB = new(new MetaPartition(f.Namespace), "obj:" + b.Uid);
        MetaEntry entryA = (await f.Metadata.GetAsync(keyA, Ct))!;
        MetaEntry entryB = (await f.Metadata.GetAsync(keyB, Ct))!;
        await f.Metadata.TryReplaceAsync(keyB, entryA.Document, entryB.ETag, Ct);
        Assert.Equal(GatewayError.IntegrityFailure, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, b.Uid, Ct))).Error);
    }

    [Fact]
    public async Task Material_record_swapped_between_objects_is_detected()
    {
        using ServiceFixture f = new();
        ManagedObject a = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("a", 1), Ct);
        ManagedObject b = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("b", 2), Ct);

        // Point b's metadata at a's material record by rewriting it with a valid MAC is impossible without K_meta, so
        // simulate a store-level swap: replace b's record content with a's record content.
        MaterialPartition part = new(f.Namespace);
        Assert.True(MaterialRecordId.TryParse(a.MaterialRecordId, out MaterialRecordId ra));
        Assert.True(MaterialRecordId.TryParse(b.MaterialRecordId, out MaterialRecordId rb));
        ProtectedRecord recordA = (await f.Material.GetAsync(part, ra, Ct))!;
        await f.Material.ScheduleDeletionAsync(part, rb, DeletionMode.Purge, Ct);
        await f.Material.PutAsync(part, rb, recordA, Ct);

        Assert.Equal(GatewayError.IntegrityFailure, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, b.Uid, Ct))).Error);
    }

    [Fact]
    public async Task Kek_unwrap_failure_is_reported_as_integrity_failure_without_details()
    {
        using ServiceFixture f = new();
        ManagedObject created = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("u"), Ct);
        f.Protector.FailUnwrap = true;
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(f.Client, created.Uid, Ct));
        Assert.Equal(GatewayError.IntegrityFailure, ex.Error);
    }

    [Fact]
    public async Task Interrupted_registration_stays_invisible_and_is_reconciled_then_name_can_be_reused()
    {
        using ServiceFixture f = new();
        FailingMaterialStore failing = new(f.Material);
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, failing, f.Protector, f.Options)]);
        using ManagedObjectService crashing = new(registry, f.Clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<ManagedObjectService>.Instance);
        await Assert.ThrowsAsync<StorageUnavailableException>(() => crashing.RegisterAsync(f.Client, ServiceFixture.AesKey("crash"), Ct));

        Assert.Empty((await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "crash" }, Ct)).Ids);

        // Before the timeout the name is still reserved by the in-flight registration.
        Assert.Equal(GatewayError.DuplicateName, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("crash"), Ct))).Error);
        Assert.Equal(0, await f.Service.ReconcileAsync(f.Namespace, Ct));

        f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await f.Service.ReconcileAsync(f.Namespace, Ct));
        ManagedObject reused = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("crash"), Ct);
        Assert.Equal([1], reused.NameGenerations); // the abandoned registration's generation is taken over
        Assert.Single((await f.Service.LocateAsync(f.Client, new LocateQuery { Name = "crash" }, Ct)).Ids);
    }

    [Fact]
    public async Task Stale_provisional_is_abandoned_inline_when_its_name_is_claimed_again()
    {
        using ServiceFixture f = new();
        FailingMaterialStore failing = new(f.Material);
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, failing, f.Protector, f.Options)]);
        using ManagedObjectService crashing = new(registry, f.Clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<ManagedObjectService>.Instance);
        await Assert.ThrowsAsync<StorageUnavailableException>(() => crashing.RegisterAsync(f.Client, ServiceFixture.AesKey("again"), Ct));
        f.Clock.Advance(f.Options.ProvisionalTimeout);
        ManagedObject created = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("again"), Ct);
        Assert.Equal([1], created.NameGenerations); // abandoned, then its generation taken over
    }

    [Fact]
    public async Task A_registration_abandoned_while_it_stores_material_purges_that_material()
    {
        // The slow registration stores its material after another registration took
        // over its name (and marked it abandoned); its commit then fails, and the orphaned record must not stay behind.
        using ServiceFixture f = new();
        MaterialRecordId? slowRecord = null;
        ManagedObject? winner = null;
        HookedMaterialStore hooked = new(f.Material, async (id, ct) =>
        {
            slowRecord = id;
            f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
            winner = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("contested", 0x22), ct);
        });
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, hooked, f.Protector, f.Options)]);
        using ManagedObjectService slow = new(registry, f.Clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<ManagedObjectService>.Instance);

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => slow.RegisterAsync(f.Client, ServiceFixture.AesKey("contested", 0x11), Ct));
        Assert.Equal(GatewayError.Conflict, ex.Error);
        Assert.NotNull(winner);
        Assert.NotNull(slowRecord);
        Assert.Null(await f.Material.GetAsync(new MaterialPartition(f.Namespace), slowRecord.Value, Ct));
        using ManagedObjectWithMaterial got = await f.Service.GetAsync(f.Client, winner.Uid, Ct);
        Assert.Equal(0x22, got.Material.Span[0]);
    }

    [Fact]
    public async Task A_purge_that_fails_after_abandoning_is_logged_and_does_not_stop_the_reconciler()
    {
        using ServiceFixture f = new();
        using CollectingLoggerFactory logs = new();
        FailingMaterialStore failing = new(f.Material, failDeletion: true);
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, failing, f.Protector, f.Options)]);
        using ManagedObjectService service = new(registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        await Assert.ThrowsAsync<StorageUnavailableException>(() => service.RegisterAsync(f.Client, ServiceFixture.AesKey("x"), Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => service.RegisterAsync(f.Client, ServiceFixture.AesKey("y"), Ct));

        f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
        Assert.Equal(2, await service.ReconcileAsync(f.Namespace, Ct));
        Assert.Equal(2, logs.Entries.Count(e => e is { EventId: 1007, Level: LogLevel.Warning } && e.Message.Contains("StorageUnavailableException", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task Abandoned_material_keeps_a_recovery_window_even_when_the_policy_asks_for_none(int recoveryDays)
    {
        // DestroyPolicy.Purge has BackendRecoveryDays 0, and 0 is accepted: a window of 0 days is an immediate purge in
        // the SQLite store, which a rolled-back Provisional document could trigger for a committed key.
        DestroyPolicy policy = recoveryDays == 0 ? DestroyPolicy.Purge : DestroyPolicy.Grace(30) with { BackendRecoveryDays = recoveryDays };
        using ServiceFixture f = new(new NamespaceOptions { DestroyPolicy = policy });
        RefusingMaterialStore store = new(f.Material, refusal: null);
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, store, f.Protector, f.Options)]);
        using ManagedObjectService service = new(registry, f.Clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<ManagedObjectService>.Instance);
        await Assert.ThrowsAsync<StorageUnavailableException>(() => service.RegisterAsync(f.Client, ServiceFixture.AesKey("x"), Ct));

        f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await service.ReconcileAsync(f.Namespace, Ct));
        DeletionMode mode = Assert.Single(store.Deletions);
        Assert.Equal(DeletionKind.Window, mode.Kind);
        Assert.Equal(7, mode.WindowDays);
    }

    [Fact]
    public async Task A_refused_deletion_of_abandoned_material_is_logged_as_refused_not_as_gone()
    {
        using ServiceFixture f = new();
        using CollectingLoggerFactory logs = new();
        RefusingMaterialStore store = new(f.Material, new StorageConflictException("The store refused the deletion (ReplicaExists).", StorageConflictReason.Refused));
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, store, f.Protector, f.Options)]);
        using ManagedObjectService service = new(registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        await Assert.ThrowsAsync<StorageUnavailableException>(() => service.RegisterAsync(f.Client, ServiceFixture.AesKey("x"), Ct));

        f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await service.ReconcileAsync(f.Namespace, Ct));
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 1390);
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Contains("ReplicaExists", refused.Message, StringComparison.Ordinal);
        Assert.Contains(f.Namespace.Value, refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1041); // not "already gone"
    }

    [Theory]
    [InlineData(0)]
    [InlineData(17)]
    public async Task Invalid_requests_are_rejected(int names)
    {
        using ServiceFixture f = new();
        RegisterRequest request = ServiceFixture.AesKey(null) with { Names = [.. Enumerable.Range(0, names).Select(i => "n" + i)] };
        if (names == 0)
        {
            request = request with { LengthBits = 128 }; // does not match 32 bytes
        }

        Assert.Equal(GatewayError.InvalidRequest, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(f.Client, request, Ct))).Error);
    }

    [Fact]
    public async Task Activation_date_in_the_past_creates_an_active_object()
    {
        using ServiceFixture f = new();
        ManagedObject created = await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("act") with { ActivationDate = f.Clock.GetUtcNow().AddMinutes(-1) }, Ct);
        Assert.Equal(ObjectState.Active, created.State);
    }

    [Fact]
    public async Task Namespace_root_key_is_created_once_across_instances()
    {
        using ServiceFixture f = new();
        ManagedObjectService[] instances = [.. Enumerable.Range(0, 6).Select(_ => f.NewService())];
        ManagedObject[] created = await Task.WhenAll(instances.Select((s, i) => s.RegisterAsync(f.Client, ServiceFixture.AesKey("root-" + i), Ct)));
        foreach (ManagedObject obj in created)
        {
            using ManagedObjectWithMaterial got = await f.Service.GetAsync(f.Client, obj.Uid, Ct);
            Assert.Equal(32, got.Material.Length);
        }

        foreach (ManagedObjectService s in instances)
        {
            s.Dispose();
        }
    }

    // Runs a hook before the first PutAsync reaches the inner store.
    private sealed class HookedMaterialStore(IMaterialStore inner, Func<MaterialRecordId, CancellationToken, Task> beforeFirstPut) : IMaterialStore
    {
        private int calls;

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                await beforeFirstPut(id, cancellationToken);
            }

            await inner.PutAsync(partition, id, record, cancellationToken);
        }

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }

    // Fails every write (so registrations stay Provisional), records the deletion modes it is asked for and, if given,
    // refuses deletions the way a backend does when the record stays (protected, replicated).
    private sealed class RefusingMaterialStore(IMaterialStore inner, StorageConflictException? refusal) : IMaterialStore
    {
        public List<DeletionMode> Deletions { get; } = [];

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => throw new StorageUnavailableException("Simulated outage.");

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
        {
            Deletions.Add(mode);
            return refusal is null ? Task.FromResult<DateTimeOffset?>(null) : throw refusal;
        }

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }

    private sealed class FailingMaterialStore(IMaterialStore inner, bool failDeletion = false) : IMaterialStore
    {
        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => throw new StorageUnavailableException("Simulated outage.");

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => failDeletion ? throw new StorageUnavailableException("Simulated outage.") : inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }
}
