using KeysGateway.Core.Admin;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>
/// Name uniqueness under concurrent claims and the re-use of name generations left by
/// abandoned registrations. The interleavings are forced with a metadata or material store that runs another
/// operation at a chosen point.
/// </summary>
public sealed class NameClaimTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_name_added_back_while_another_object_registers_it_is_withdrawn()
    {
        // Object A removed the name and adds it back; a registration of the name runs between A's claim of its
        // old generation and the write of A's document. Before the fix both objects ended up with the name.
        HookedMetadataStore store = new();
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(metadata: store);
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await service.RegisterAsync(admin, ServiceFixture.AesKey("shared"), Ct);
        await service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);

        ManagedObject? other = null;
        store.BeforeReplace = async key =>
        {
            if (key.Key == MetadataLayout.ObjectKey(f.Namespace, a.Uid).Key && other is null)
            {
                using ManagedObjectService second = f.NewService();
                other = await second.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x22), Ct);
            }
        };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct));
        Assert.Equal(GatewayError.DuplicateName, ex.Error);
        Assert.NotNull(other);
        Assert.Empty((await service.GetMetadataAsync(admin, a.Uid, Ct)).Names);
        Assert.Equal(other.Uid, Assert.Single((await service.LocateAsync(admin, new LocateQuery { Name = "shared" }, Ct)).Ids).Value);
        await AssertNoDuplicateNamesAsync(f);

        CollectingLoggerFactory.LogEntry conflict = Assert.Single(logs.Entries, e => e.EventId == 1373);
        Assert.Equal(LogLevel.Debug, conflict.Level);
        Assert.Contains(other.Uid, conflict.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry withdrawn = Assert.Single(logs.Entries, e => e.EventId == 1375);
        Assert.Equal(LogLevel.Debug, withdrawn.Level);
        Assert.Contains("(restored)", withdrawn.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_registration_that_races_an_object_adding_the_name_back_is_abandoned()
    {
        // The other order: A adds the name back completely between the registration's walk over the generations
        // and its claim of the next free one. The registration finds A afterwards and gives up.
        HookedMetadataStore store = new();
        using ServiceFixture f = new(metadata: store);
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared"), Ct);
        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);

        bool ran = false;
        store.BeforeInsert = async key =>
        {
            if (key.Key.StartsWith(MetadataLayout.NamePrefix, StringComparison.Ordinal) && key.Key.EndsWith(":g2", StringComparison.Ordinal) && !ran)
            {
                ran = true;
                using ManagedObjectService second = f.NewService();
                await second.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct);
            }
        };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x22), Ct));
        Assert.Equal(GatewayError.DuplicateName, ex.Error);
        Assert.True(ran);
        Assert.Equal(a.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "shared" }, Ct)).Ids).Value);
        await AssertNoDuplicateNamesAsync(f);
    }

    [Fact]
    public async Task A_timed_out_registration_is_abandoned_before_a_name_is_added_back_past_it()
    {
        // HeldLaterAsync passed over a timed-out Provisional holder without abandoning it; a registration that was
        // only slow could then still commit, and two objects held the name.
        HookedMetadataStore store = new();
        using ServiceFixture f = new(metadata: store);
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared"), Ct);
        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);

        bool ran = false;
        SlowMaterialStore slowStore = new(f.Material, async () =>
        {
            ran = true;
            f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
            await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct);
        });
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, slowStore, f.Protector, f.Options)]);
        using ManagedObjectService slow = new(registry, f.Clock, NullLogger<ManagedObjectService>.Instance);

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => slow.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x22), Ct));
        Assert.Equal(GatewayError.Conflict, ex.Error); // abandoned while it stored its material, so its commit fails
        Assert.True(ran);
        Assert.Equal(["shared"], (await f.Service.GetMetadataAsync(admin, a.Uid, Ct)).Names);
        Assert.Equal(a.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "shared" }, Ct)).Ids).Value);
        await AssertNoDuplicateNamesAsync(f);
    }

    [Fact]
    public async Task A_withdrawal_after_a_concurrent_change_removes_only_the_names()
    {
        HookedMetadataStore store = new();
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(metadata: store);
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await service.RegisterAsync(admin, ServiceFixture.AesKey("shared"), Ct);
        await service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);

        int calls = 0;
        bool inHook = false;
        store.BeforeReplace = async key =>
        {
            if (inHook || key.Key != MetadataLayout.ObjectKey(f.Namespace, a.Uid).Key)
            {
                return;
            }

            inHook = true;
            using ManagedObjectService second = f.NewService();
            if (++calls == 1)
            {
                await second.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x22), Ct); // before A's own write
            }
            else if (calls == 2)
            {
                await second.UpdateAttributesAsync(admin, a.Uid, o => o with { Groups = ["late"] }, Ct); // before the restore
            }

            inHook = false;
        };

        await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct));
        ManagedObject after = await service.GetMetadataAsync(admin, a.Uid, Ct);
        Assert.Empty(after.Names);
        Assert.Equal(["late"], after.Groups); // the concurrent change stays
        Assert.Contains("(removed)", Assert.Single(logs.Entries, e => e.EventId == 1375).Message, StringComparison.Ordinal);
        await AssertNoDuplicateNamesAsync(f);
    }

    [Fact]
    public async Task A_withdrawal_that_never_gets_through_is_a_warning()
    {
        HookedMetadataStore store = new();
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(metadata: store);
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await service.RegisterAsync(admin, ServiceFixture.AesKey("shared"), Ct);
        await service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);

        int calls = 0;
        bool inHook = false;
        store.BeforeReplace = async key =>
        {
            if (inHook || key.Key != MetadataLayout.ObjectKey(f.Namespace, a.Uid).Key)
            {
                return;
            }

            inHook = true;
            using ManagedObjectService second = f.NewService();
            int call = ++calls;
            if (call == 1)
            {
                await second.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x22), Ct);
            }
            else
            {
                await second.UpdateAttributesAsync(admin, a.Uid, o => o with { Groups = ["g" + call] }, Ct); // every write of A loses
            }

            inHook = false;
        };

        await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct));
        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 1376);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains(a.Uid, warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1375);
    }

    [Fact]
    public async Task A_refused_rename_does_not_give_back_a_name_another_object_claimed_meanwhile()
    {
        // A renames "old" to "new". A registration of "new" runs before A's write, so A's rename is refused and A's
        // document is put back. Before that, another registration takes "old", which was free while A's document showed
        // only "new". Putting A back used to give it "old" again, and two objects held it.
        HookedMetadataStore store = new();
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(metadata: store);
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await service.RegisterAsync(admin, ServiceFixture.AesKey("old"), Ct);

        int calls = 0;
        bool inHook = false;
        ManagedObject? takesNew = null;
        ManagedObject? takesOld = null;
        store.BeforeReplace = async key =>
        {
            if (inHook || key.Key != MetadataLayout.ObjectKey(f.Namespace, a.Uid).Key)
            {
                return;
            }

            inHook = true;
            using ManagedObjectService second = f.NewService();
            if (++calls == 1)
            {
                takesNew = await second.RegisterAsync(admin, ServiceFixture.AesKey("new", 0x22), Ct); // before A's own write
            }
            else if (calls == 2)
            {
                takesOld = await second.RegisterAsync(admin, ServiceFixture.AesKey("old", 0x33), Ct); // before A is put back
            }

            inHook = false;
        };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["new"] }, Ct));
        Assert.Equal(GatewayError.DuplicateName, ex.Error);
        Assert.NotNull(takesNew);
        Assert.NotNull(takesOld);
        store.BeforeReplace = null;

        Assert.Empty((await service.GetMetadataAsync(admin, a.Uid, Ct)).Names);
        Assert.Equal(takesOld.Uid, Assert.Single((await service.LocateAsync(admin, new LocateQuery { Name = "old" }, Ct)).Ids).Value);
        Assert.Equal(takesNew.Uid, Assert.Single((await service.LocateAsync(admin, new LocateQuery { Name = "new" }, Ct)).Ids).Value);
        await AssertNoDuplicateNamesAsync(f);

        CollectingLoggerFactory.LogEntry taken = Assert.Single(logs.Entries, e => e.EventId == 1380);
        Assert.Equal(LogLevel.Debug, taken.Level);
        Assert.Contains(takesOld.Uid, taken.Message, StringComparison.Ordinal);
        Assert.Contains(a.Uid, taken.Message, StringComparison.Ordinal);
        Assert.Contains(logs.Entries, e => e.EventId == 1375 && e.Message.Contains("(removed)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Abandoned_registrations_do_not_use_up_generations_of_a_name()
    {
        // Every abandoned registration used up a generation for good (up to 10,000, then the name was refused),
        // and Locate by the name walked all of them.
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new();
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = Admin(f);
        NamespaceRegistry failing = new([new GatewayNamespace(f.Namespace, f.Metadata, new SlowMaterialStore(f.Material, () => throw new StorageUnavailableException("Simulated outage.")), f.Protector, f.Options)]);
        using ManagedObjectService crashing = new(failing, f.Clock, NullLogger<ManagedObjectService>.Instance);
        for (int i = 0; i < 20; i++)
        {
            await Assert.ThrowsAsync<StorageUnavailableException>(() => crashing.RegisterAsync(admin, ServiceFixture.AesKey("busy"), Ct));
            f.Clock.Advance(f.Options.ProvisionalTimeout + TimeSpan.FromSeconds(1));
            if (i % 2 == 0)
            {
                await service.ReconcileAsync(f.Namespace, Ct); // abandoned by the reconciler, or else inline by the next claim
            }
        }

        ManagedObject created = await service.RegisterAsync(admin, ServiceFixture.AesKey("busy"), Ct);
        Assert.Equal([1], created.NameGenerations);
        Assert.Equal(1, await CountAsync(f, MetadataLayout.NamePrefix));
        Assert.Equal(created.Uid, Assert.Single((await service.LocateAsync(admin, new LocateQuery { Name = "busy" }, Ct)).Ids).Value);
        Assert.Contains(logs.Entries, e => e is { EventId: 1374, Level: LogLevel.Trace } && e.Message.Contains("(abandoned)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Live_and_destroyed_holders_keep_their_generations()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        ManagedObject first = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("kept"), Ct);
        Assert.Equal(GatewayError.DuplicateName, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.RegisterAsync(admin, ServiceFixture.AesKey("kept", 0x22), Ct))).Error);
        await f.Service.DestroyAsync(admin, first.Uid, Ct);

        ManagedObject second = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("kept", 0x33), Ct);
        Assert.Equal([2], second.NameGenerations);
        Assert.Equal(first.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "kept", State = ObjectState.Destroyed }, Ct)).Ids).Value);
        Assert.Equal(second.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "kept" }, Ct)).Ids).Value);

        // A removed name is re-used by its object at its old generation.
        await f.Service.UpdateAttributesAsync(admin, second.Uid, o => o with { Names = [] }, Ct);
        ManagedObject back = await f.Service.UpdateAttributesAsync(admin, second.Uid, o => o with { Names = ["kept"] }, Ct);
        Assert.Equal([2], back.NameGenerations);
        await AssertNoDuplicateNamesAsync(f);
    }

    private static GatewayPrincipal Admin(ServiceFixture f) => new("admin", f.Namespace, All, "test");

    private static async Task AssertNoDuplicateNamesAsync(ServiceFixture f)
    {
        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(f.Registry.GetNamespace(f.Namespace), deep: false, Ct);
        Assert.DoesNotContain(report.Findings, x => x.Code is "DUPLICATE_NAME" or "NAME_INDEX_MISSING");
    }

    private static async Task<int> CountAsync(ServiceFixture f, string prefix)
    {
        int count = 0;
        await foreach (MetaEntry _ in f.Metadata.QueryAsync(
            new MetaPartition(f.Namespace), new MetaFilter(prefix, new Dictionary<string, string>(StringComparer.Ordinal)), new MetaPage(null, 1000), Ct))
        {
            count++;
        }

        return count;
    }

    /// <summary>An in-memory metadata store that runs a hook before inserts and replacements.</summary>
    private sealed class HookedMetadataStore : IMetadataStore
    {
        private readonly InMemoryMetadataStore inner = new();

        public Func<MetaKey, Task>? BeforeInsert { get; set; }

        public Func<MetaKey, Task>? BeforeReplace { get; set; }

        public MetadataStoreCapabilities Capabilities => inner.Capabilities;

        public async Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken)
        {
            if (BeforeInsert is { } hook)
            {
                await hook(key);
            }

            return await inner.TryInsertAsync(key, document, cancellationToken);
        }

        public Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken) => inner.GetAsync(key, cancellationToken);

        public async Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken)
        {
            if (BeforeReplace is { } hook)
            {
                await hook(key);
            }

            return await inner.TryReplaceAsync(key, document, expected, cancellationToken);
        }

        public IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
            => inner.QueryAsync(partition, filter, page, cancellationToken);
    }

    /// <summary>A material store that runs a hook before the first record is stored.</summary>
    private sealed class SlowMaterialStore(IMaterialStore inner, Func<Task> beforePut) : IMaterialStore
    {
        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
        {
            await beforePut();
            await inner.PutAsync(partition, id, record, cancellationToken);
        }

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }
}
