using System.Runtime.InteropServices;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.TestUtilities;

namespace KeysGateway.Storage.Tests;

public sealed class InMemoryMaterialStoreTests
{
    private static readonly MaterialPartition PartitionA = new(NamespaceId.Parse("ns-a"));
    private static readonly MaterialPartition PartitionB = new(NamespaceId.Parse("ns-b"));

    private readonly ManualTimeProvider clock = new();
    private readonly InMemoryMaterialStore store;

    public InMemoryMaterialStoreTests() => store = new InMemoryMaterialStore(clock);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Capabilities_match_the_contract()
    {
        Assert.Equal(new MaterialStoreCapabilities("in-memory", 64 * 1024, 0, 30, SupportsPurge: true, IsDurableReplicated: false), store.Capabilities);
    }

    [Fact]
    public async Task Put_and_get_round_trip_with_copies()
    {
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = [1, 2, 3];
        await store.PutAsync(PartitionA, id, new ProtectedRecord(1, payload), Ct);
        payload[0] = 99;

        ProtectedRecord? record = await store.GetAsync(PartitionA, id, Ct);
        Assert.NotNull(record);
        Assert.Equal(1, record.FormatVersion);
        Assert.Equal(new byte[] { 1, 2, 3 }, record.Payload.ToArray());
        Assert.True(MemoryMarshal.TryGetArray(record.Payload, out ArraySegment<byte> segment));
        segment.Array![segment.Offset] = 77;
        Assert.Equal(new byte[] { 1, 2, 3 }, (await store.GetAsync(PartitionA, id, Ct))!.Payload.ToArray());
    }

    [Fact]
    public async Task Records_are_created_once()
    {
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartitionA, id, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(PartitionA, id, new ProtectedRecord(1, new byte[] { 2 }), Ct));
        Assert.Equal(new byte[] { 1 }, (await store.GetAsync(PartitionA, id, Ct))!.Payload.ToArray());
    }

    [Fact]
    public async Task Missing_record_returns_null()
    {
        Assert.Null(await store.GetAsync(PartitionA, MaterialRecordId.New(), Ct));
        Assert.Null(await store.ScheduleDeletionAsync(PartitionA, MaterialRecordId.New(), DeletionMode.Window(7), Ct));
        Assert.False(await store.CancelDeletionAsync(PartitionA, MaterialRecordId.New(), Ct));
    }

    [Fact]
    public async Task Pending_deletion_hides_record_and_cancel_restores_it()
    {
        MaterialRecordId id = await PutAsync(PartitionA);

        DateTimeOffset? deletionDate = await store.ScheduleDeletionAsync(PartitionA, id, DeletionMode.Window(7), Ct);

        Assert.Equal(clock.GetUtcNow().AddDays(7), deletionDate);
        Assert.Null(await store.GetAsync(PartitionA, id, Ct));
        MaterialRecordInfo pending = Assert.Single(await ListAsync(PartitionA));
        Assert.True(pending.IsPendingDeletion);
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(PartitionA, id, new ProtectedRecord(1, new byte[] { 9 }), Ct));

        Assert.True(await store.CancelDeletionAsync(PartitionA, id, Ct));
        Assert.NotNull(await store.GetAsync(PartitionA, id, Ct));
        Assert.False(Assert.Single(await ListAsync(PartitionA)).IsPendingDeletion);
        Assert.False(await store.CancelDeletionAsync(PartitionA, id, Ct));
    }

    [Fact]
    public async Task Record_is_gone_after_the_window()
    {
        MaterialRecordId id = await PutAsync(PartitionA);
        await store.ScheduleDeletionAsync(PartitionA, id, DeletionMode.Window(7), Ct);
        clock.Advance(TimeSpan.FromDays(7));

        Assert.False(await store.CancelDeletionAsync(PartitionA, id, Ct));
        Assert.Null(await store.GetAsync(PartitionA, id, Ct));
        Assert.Empty(await ListAsync(PartitionA));
    }

    [Fact]
    public async Task Purge_removes_record()
    {
        MaterialRecordId id = await PutAsync(PartitionA);

        Assert.Equal(clock.GetUtcNow(), await store.ScheduleDeletionAsync(PartitionA, id, DeletionMode.Purge, Ct));

        Assert.Null(await store.GetAsync(PartitionA, id, Ct));
        Assert.False(await store.CancelDeletionAsync(PartitionA, id, Ct));
        Assert.Empty(await ListAsync(PartitionA));
    }

    [Fact]
    public async Task Mark_destroyed_is_reported_by_list()
    {
        MaterialRecordId destroyed = await PutAsync(PartitionA);
        MaterialRecordId kept = await PutAsync(PartitionA);

        await store.MarkDestroyedAsync(PartitionA, destroyed, Ct);

        List<MaterialRecordInfo> listed = await ListAsync(PartitionA);
        Assert.Equal(2, listed.Count);
        Assert.True(listed.Single(r => r.Id == destroyed).IsDestroyed);
        Assert.False(listed.Single(r => r.Id == kept).IsDestroyed);
        Assert.Equal(clock.GetUtcNow(), listed[0].CreatedOn);
        Assert.Null(await store.GetAsync(PartitionA, destroyed, Ct)); // destroyed material is never served
        Assert.NotNull(await store.GetAsync(PartitionA, kept, Ct));
    }

    [Fact]
    public async Task Partitions_are_isolated()
    {
        MaterialRecordId id = await PutAsync(PartitionA);

        Assert.Null(await store.GetAsync(PartitionB, id, Ct));
        Assert.Empty(await ListAsync(PartitionB));
        await store.PutAsync(PartitionB, id, new ProtectedRecord(2, new byte[] { 5 }), Ct);
        await store.ScheduleDeletionAsync(PartitionB, id, DeletionMode.Purge, Ct);

        Assert.NotNull(await store.GetAsync(PartitionA, id, Ct));
        Assert.Single(await ListAsync(PartitionA));
    }

    [Fact]
    public async Task Invalid_requests_are_rejected()
    {
        MaterialRecordId id = await PutAsync(PartitionA);
        await Assert.ThrowsAsync<ArgumentException>(() => store.PutAsync(PartitionA, MaterialRecordId.New(), new ProtectedRecord(1, new byte[(64 * 1024) + 1]), Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.ScheduleDeletionAsync(PartitionA, id, DeletionMode.Window(31), Ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.ScheduleDeletionAsync(PartitionA, id, default, Ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.GetAsync(PartitionA, default, Ct));
    }

    private async Task<MaterialRecordId> PutAsync(MaterialPartition partition)
    {
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(partition, id, new ProtectedRecord(1, new byte[] { 1, 2 }), Ct);
        return id;
    }

    private async Task<List<MaterialRecordInfo>> ListAsync(MaterialPartition partition)
    {
        List<MaterialRecordInfo> result = new();
        await foreach (MaterialRecordInfo info in store.ListAsync(partition, Ct))
        {
            result.Add(info);
        }

        return result;
    }
}
