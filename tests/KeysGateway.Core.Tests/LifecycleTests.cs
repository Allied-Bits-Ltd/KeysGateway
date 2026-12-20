using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

public sealed class LifecycleTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static GatewayPrincipal Admin(ServiceFixture f) => new("admin", f.Namespace, All, "test");

    [Fact]
    public async Task Create_generates_a_random_aes_key_of_the_requested_length()
    {
        using ServiceFixture f = new();
        ManagedObject a = await f.Service.CreateAsync(f.Client, new CreateKeyRequest { Algorithm = "AES", LengthBits = 256, Names = ["k1"] }, Ct);
        ManagedObject b = await f.Service.CreateAsync(f.Client, new CreateKeyRequest { Algorithm = "AES", LengthBits = 128 }, Ct);
        using ManagedObjectWithMaterial ma = await f.Service.GetAsync(f.Client, a.Uid, Ct);
        using ManagedObjectWithMaterial mb = await f.Service.GetAsync(f.Client, b.Uid, Ct);
        Assert.Equal(32, ma.Material.Length);
        Assert.Equal(16, mb.Material.Length);
        Assert.False(ma.Material.Span[..16].SequenceEqual(mb.Material.Span));
        Assert.Equal(ObjectState.PreActive, a.State);

        GatewayException bad = await Assert.ThrowsAsync<GatewayException>(() => f.Service.CreateAsync(f.Client, new CreateKeyRequest { Algorithm = "AES", LengthBits = 100 }, Ct));
        Assert.Equal(GatewayError.InvalidRequest, bad.Error);
        GatewayException des = await Assert.ThrowsAsync<GatewayException>(() => f.Service.CreateAsync(f.Client, new CreateKeyRequest { Algorithm = "DES", LengthBits = 64 }, Ct));
        Assert.Equal(GatewayError.NotSupported, des.Error);
    }

    [Fact]
    public async Task State_machine_follows_kmip_transitions()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("sm"), Ct);

        GatewayException notActive = await Assert.ThrowsAsync<GatewayException>(() => f.Service.RevokeAsync(admin, obj.Uid, new RevocationRequest(false, 5, null, null), Ct));
        Assert.Equal(GatewayError.WrongState, notActive.Error);

        ManagedObject active = await f.Service.ActivateAsync(admin, obj.Uid, Ct);
        Assert.Equal(ObjectState.Active, active.State);
        Assert.Equal(f.Clock.GetUtcNow(), active.ActivationDate);
        Assert.Equal(GatewayError.WrongState, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.ActivateAsync(admin, obj.Uid, Ct))).Error);
        Assert.Equal(GatewayError.WrongState, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.DestroyAsync(admin, obj.Uid, Ct))).Error);

        f.Clock.Advance(TimeSpan.FromHours(1));
        ManagedObject deactivated = await f.Service.RevokeAsync(admin, obj.Uid, new RevocationRequest(false, 6, "retired", null), Ct);
        Assert.Equal(ObjectState.Deactivated, deactivated.State);
        Assert.Equal(f.Clock.GetUtcNow(), deactivated.DeactivationDate);
        Assert.Equal("retired", deactivated.RevocationMessage);

        // Get on Deactivated is allowed by default.
        using ManagedObjectWithMaterial stillReadable = await f.Service.GetAsync(admin, obj.Uid, Ct);
        Assert.Equal(32, stillReadable.Material.Length);

        ManagedObject compromised = await f.Service.RevokeAsync(admin, obj.Uid, new RevocationRequest(true, 2, null, null), Ct);
        Assert.Equal(ObjectState.Compromised, compromised.State);
        Assert.Equal(obj.Created, compromised.CompromiseOccurrenceDate);

        ManagedObject destroyed = await f.Service.DestroyAsync(admin, obj.Uid, Ct);
        Assert.Equal(ObjectState.DestroyedCompromised, destroyed.State);
        Assert.Equal(GatewayError.ObjectDestroyed, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.ActivateAsync(admin, obj.Uid, Ct))).Error);
        Assert.Equal(GatewayError.ObjectDestroyed, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(admin, obj.Uid, Ct))).Error);

        // Metadata stays as a tombstone.
        Assert.Equal(ObjectState.DestroyedCompromised, (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State);
    }

    [Fact]
    public async Task Compromise_of_a_destroyed_object_moves_it_to_destroyed_compromised()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey(null), Ct);
        await f.Service.DestroyAsync(admin, obj.Uid, Ct);
        DateTimeOffset when = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        ManagedObject after = await f.Service.RevokeAsync(admin, obj.Uid, new RevocationRequest(true, 2, null, when), Ct);
        Assert.Equal(ObjectState.DestroyedCompromised, after.State);
        Assert.Equal(when, after.CompromiseOccurrenceDate);
    }

    [Fact]
    public async Task Destroy_needs_the_permission_and_a_namespace_that_allows_it()
    {
        using ServiceFixture closed = new();
        ManagedObject obj = await closed.Service.RegisterAsync(closed.Client, ServiceFixture.AesKey(null), Ct);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => closed.Service.DestroyAsync(Admin(closed), obj.Uid, Ct))).Error);

        using ServiceFixture open = new(new NamespaceOptions { AllowDestroy = true });
        ManagedObject obj2 = await open.Service.RegisterAsync(open.Client, ServiceFixture.AesKey(null), Ct);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => open.Service.DestroyAsync(open.Client, obj2.Uid, Ct))).Error);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => open.Service.ActivateAsync(open.Client, obj2.Uid, Ct))).Error);
    }

    [Fact]
    public async Task Grace_policy_tags_the_material_at_once_and_requests_deletion_after_the_grace_period()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Grace(30) });
        GatewayPrincipal admin = Admin(f);
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("g"), Ct);
        ManagedObject destroyed = await f.Service.DestroyAsync(admin, obj.Uid, Ct);
        Assert.Equal(f.Clock.GetUtcNow().AddDays(30), destroyed.MaterialDeletionDate);
        Assert.True(destroyed.MaterialDestroyTagged);
        Assert.False(destroyed.MaterialDeletionRequested);

        MaterialRecordInfo record = await SingleRecordAsync(f);
        Assert.True(record.IsDestroyed);
        Assert.False(record.IsPendingDeletion);

        f.Clock.Advance(TimeSpan.FromDays(29));
        Assert.Equal(0, await f.Service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        Assert.False((await SingleRecordAsync(f)).IsPendingDeletion);

        f.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(1, await f.Service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        Assert.True((await SingleRecordAsync(f)).IsPendingDeletion);
        ManagedObject retired = await f.Service.GetMetadataAsync(admin, obj.Uid, Ct);
        Assert.True(retired.MaterialDeletionRequested);
        Assert.NotNull(retired.MaterialRecoverableUntil);

        // Idempotent.
        Assert.Equal(0, await f.Service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
    }

    [Fact]
    public async Task Immediate_and_purge_policies_hand_the_material_over_at_once()
    {
        using ServiceFixture immediate = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Immediate });
        ManagedObject a = await immediate.Service.RegisterAsync(Admin(immediate), ServiceFixture.AesKey(null), Ct);
        ManagedObject da = await immediate.Service.DestroyAsync(Admin(immediate), a.Uid, Ct);
        Assert.True(da.MaterialDeletionRequested);
        Assert.True((await SingleRecordAsync(immediate)).IsPendingDeletion);

        using ServiceFixture purge = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Purge });
        ManagedObject b = await purge.Service.RegisterAsync(Admin(purge), ServiceFixture.AesKey(null), Ct);
        ManagedObject db = await purge.Service.DestroyAsync(Admin(purge), b.Uid, Ct);
        Assert.True(db.MaterialDeletionRequested);
        Assert.Empty(await ListRecordsAsync(purge));
    }

    [Fact]
    public async Task Material_retirement_retries_when_the_backend_was_unavailable()
    {
        FlakyMaterialStore flaky = new();
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Immediate }, material: flaky);
        ManagedObject obj = await f.Service.RegisterAsync(Admin(f), ServiceFixture.AesKey(null), Ct);
        flaky.Fail = true;
        ManagedObject destroyed = await f.Service.DestroyAsync(Admin(f), obj.Uid, Ct);
        Assert.Equal(ObjectState.Destroyed, destroyed.State);
        Assert.False(destroyed.MaterialDestroyTagged);
        Assert.Equal(GatewayError.ObjectDestroyed, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.GetAsync(Admin(f), obj.Uid, Ct))).Error);

        Assert.Equal(0, await f.Service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        flaky.Fail = false;
        Assert.Equal(1, await f.Service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        ManagedObject after = await f.Service.GetMetadataAsync(Admin(f), obj.Uid, Ct);
        Assert.True(after.MaterialDestroyTagged && after.MaterialDeletionRequested);
    }

    [Fact]
    public async Task A_refused_deletion_is_not_recorded_as_done_and_does_not_stop_the_others()
    {
        // A deletion refused while the material still exists was recorded as
        // "already gone", and a conflict stopped the retirement pass for the whole namespace.
        FlakyMaterialStore flaky = new() { RefuseDeletion = true };
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Immediate }, material: flaky);
        using ManagedObjectService service = new(f.Registry, f.Clock, Microsoft.Extensions.Logging.LoggerFactoryExtensions.CreateLogger<ManagedObjectService>(logs));
        ManagedObject a = await service.RegisterAsync(Admin(f), ServiceFixture.AesKey("a"), Ct);
        ManagedObject b = await service.RegisterAsync(Admin(f), ServiceFixture.AesKey("b"), Ct);

        ManagedObject destroyed = await service.DestroyAsync(Admin(f), a.Uid, Ct); // succeeds although the store refuses
        Assert.Equal(ObjectState.Destroyed, destroyed.State);
        Assert.False(destroyed.MaterialDeletionRequested);
        await service.DestroyAsync(Admin(f), b.Uid, Ct);

        Assert.Equal(0, await service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        // Both objects were tried in the pass: a warning for each at Destroy, then Debug (event 1372) in the pass.
        Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1008));
        Assert.Equal(2, logs.Entries.Count(e => e is { EventId: 1372, Level: Microsoft.Extensions.Logging.LogLevel.Debug }));
        Assert.False((await service.GetMetadataAsync(Admin(f), a.Uid, Ct)).MaterialDeletionRequested);

        flaky.RefuseDeletion = false;
        Assert.Equal(2, await service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        Assert.True((await service.GetMetadataAsync(Admin(f), a.Uid, Ct)).MaterialDeletionRequested);
    }

    [Fact]
    public async Task Name_is_reusable_after_destroy_and_locate_skips_the_tombstone()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        ManagedObject first = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("reuse"), Ct);
        await f.Service.DestroyAsync(admin, first.Uid, Ct);
        ManagedObject second = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("reuse", 0x11), Ct);
        LocateResult found = await f.Service.LocateAsync(admin, new LocateQuery { Name = "reuse" }, Ct);
        Assert.Equal(second.Uid, Assert.Single(found.Ids).Value);
    }

    [Fact]
    public async Task Attribute_update_claims_new_names_and_releases_removed_ones()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = Admin(f);
        ManagedObject a = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("a1"), Ct);
        ManagedObject b = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("b1"), Ct);

        GatewayException taken = await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [.. o.Names, "b1"] }, Ct));
        Assert.Equal(GatewayError.DuplicateName, taken.Error);
        GatewayException own = await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [.. o.Names, "a1"] }, Ct));
        Assert.Equal(GatewayError.DuplicateName, own.Error);

        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["a2"], Groups = ["g"] }, Ct);
        Assert.Empty((await f.Service.LocateAsync(admin, new LocateQuery { Name = "a1" }, Ct)).Ids);
        Assert.Equal(a.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "a2" }, Ct)).Ids).Value);
        Assert.Equal(a.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Group = "g" }, Ct)).Ids).Value);

        // The released name can be taken by another object, and re-adding an old name to its holder yields one hit.
        await f.Service.UpdateAttributesAsync(admin, b.Uid, o => o with { Names = [.. o.Names, "a1"] }, Ct);
        Assert.Equal(b.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "a1" }, Ct)).Ids).Value);
        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct);
        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["a2"] }, Ct);
        Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "a2" }, Ct)).Ids);

        await Assert.ThrowsAsync<InvalidOperationException>(() => f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { State = ObjectState.Active }, Ct));
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(f.Client, a.Uid, o => o, Ct))).Error);
    }

    [Fact]
    public async Task Racing_activate_and_destroy_never_resurrect_a_destroyed_object()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        for (int round = 0; round < 20; round++)
        {
            ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey(null), Ct);
            ManagedObjectService other = f.NewService();
            Task activate = Task.Run(() => other.ActivateAsync(admin, obj.Uid, Ct), Ct);
            Task destroy = Task.Run(() => f.Service.DestroyAsync(admin, obj.Uid, Ct), Ct);
            try
            {
                await Task.WhenAll(activate, destroy);
            }
            catch (GatewayException)
            {
                // One of them may lose; either order is valid.
            }

            ObjectState final = (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State;
            Assert.True(destroy.IsCompletedSuccessfully ? final == ObjectState.Destroyed : final == ObjectState.Active, $"round {round}: {final}");
            other.Dispose();
        }
    }

    [Fact]
    public async Task Dates_drive_the_state_when_they_pass()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = Admin(f);
        RegisterRequest request = ServiceFixture.AesKey("dated") with { ActivationDate = f.Clock.GetUtcNow().AddHours(1) };
        ManagedObject obj = await f.Service.RegisterAsync(admin, request, Ct);
        Assert.Equal(ObjectState.PreActive, obj.State);
        Assert.Empty((await f.Service.LocateAsync(admin, new LocateQuery { State = ObjectState.Active }, Ct)).Ids);

        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(ObjectState.Active, (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State);
        Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { State = ObjectState.Active }, Ct)).Ids);
        Assert.Equal(GatewayError.WrongState, (await Assert.ThrowsAsync<GatewayException>(() => f.Service.DestroyAsync(admin, obj.Uid, Ct))).Error);

        // Setting the Deactivation Date in the past deactivates at once (how SecureBlackbox's KMIPClient deactivates).
        GatewayException noLifecycle = await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(
            new GatewayPrincipal("m", f.Namespace, GatewayPermissions.DatabaseClient | GatewayPermissions.ModifyAttributes, "test"),
            obj.Uid,
            o => o with { DeactivationDate = f.Clock.GetUtcNow() },
            Ct));
        Assert.Equal(GatewayError.PermissionDenied, noLifecycle.Error);
        GatewayException lateActivation = await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(admin, obj.Uid, o => o with { ActivationDate = f.Clock.GetUtcNow() }, Ct));
        Assert.Equal(GatewayError.WrongState, lateActivation.Error);

        ManagedObject deactivated = await f.Service.UpdateAttributesAsync(admin, obj.Uid, o => o with { DeactivationDate = f.Clock.GetUtcNow().AddMinutes(-1) }, Ct);
        Assert.Equal(ObjectState.Deactivated, deactivated.State);
        Assert.Equal(ObjectState.Destroyed, (await f.Service.DestroyAsync(admin, obj.Uid, Ct)).State);
    }

    [Fact]
    public async Task Future_deactivation_date_takes_effect_later()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = Admin(f);
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey(null) with { ActivationDate = f.Clock.GetUtcNow() }, Ct);
        Assert.Equal(ObjectState.Active, obj.State);
        await f.Service.UpdateAttributesAsync(admin, obj.Uid, o => o with { DeactivationDate = f.Clock.GetUtcNow().AddDays(1) }, Ct);
        Assert.Equal(ObjectState.Active, (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State);
        f.Clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(ObjectState.Deactivated, (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => f.Service.UpdateAttributesAsync(admin, obj.Uid, o => o with { State = ObjectState.Active }, Ct));
    }

    private static async Task<List<MaterialRecordInfo>> ListRecordsAsync(ServiceFixture f)
    {
        List<MaterialRecordInfo> list = [];
        await foreach (MaterialRecordInfo info in f.Material.ListAsync(new MaterialPartition(f.Namespace), Ct))
        {
            list.Add(info);
        }

        return list;
    }

    private static async Task<MaterialRecordInfo> SingleRecordAsync(ServiceFixture f) => Assert.Single(await ListRecordsAsync(f));

    /// <summary>A material store whose tagging and deletion fail while <see cref="Fail"/> is set.</summary>
    internal sealed class FlakyMaterialStore : IMaterialStore
    {
        private readonly KeysGateway.Core.Storage.InMemory.InMemoryMaterialStore inner = new();

        public bool Fail { get; set; }

        /// <summary>Gets or sets a value indicating whether deletions are refused while the record stays (purge protection).</summary>
        public bool RefuseDeletion { get; set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
        {
            if (Fail)
            {
                throw new StorageUnavailableException("down");
            }

            if (RefuseDeletion)
            {
                throw new StorageConflictException("refused", StorageConflictReason.Refused);
            }

            return inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);
        }

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => Fail ? throw new StorageUnavailableException("down") : inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken)
            => inner.ListAsync(partition, cancellationToken);
    }
}
