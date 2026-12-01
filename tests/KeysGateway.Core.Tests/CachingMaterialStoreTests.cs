using KeysGateway.Core.Storage;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

public sealed class CachingMaterialStoreTests
{
    private static readonly MaterialPartition Part = new(NamespaceId.Parse("pg-a"));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Repeated_reads_are_served_from_the_cache()
    {
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner);
        MaterialRecordId id = MaterialRecordId.New();
        await inner.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 1, 2 }), Ct);
        for (int i = 0; i < 5; i++)
        {
            Assert.NotNull(await cache.GetAsync(Part, id, Ct));
        }

        Assert.Equal(1, inner.Gets);
    }

    [Fact]
    public async Task Missing_records_are_not_cached()
    {
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner);
        MaterialRecordId id = MaterialRecordId.New();
        Assert.Null(await cache.GetAsync(Part, id, Ct));
        Assert.Null(await cache.GetAsync(Part, id, Ct));
        Assert.Equal(2, inner.Gets);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public async Task Deletion_and_destruction_evict()
    {
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner);
        MaterialRecordId a = MaterialRecordId.New(), b = MaterialRecordId.New();
        await cache.PutAsync(Part, a, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        await cache.PutAsync(Part, b, new ProtectedRecord(1, new byte[] { 2 }), Ct);
        await cache.ScheduleDeletionAsync(Part, a, DeletionMode.Purge, Ct);
        await cache.MarkDestroyedAsync(Part, b, Ct);
        Assert.Equal(0, cache.Count);
        Assert.Null(await cache.GetAsync(Part, a, Ct));
    }

    [Fact]
    public async Task Capacity_is_bounded_with_lru_eviction()
    {
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner, capacity: 2);
        MaterialRecordId[] ids = [MaterialRecordId.New(), MaterialRecordId.New(), MaterialRecordId.New()];
        foreach (MaterialRecordId id in ids)
        {
            await inner.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 9 }), Ct);
        }

        await cache.GetAsync(Part, ids[0], Ct);
        await cache.GetAsync(Part, ids[1], Ct);
        await cache.GetAsync(Part, ids[0], Ct); // ids[0] most recent
        await cache.GetAsync(Part, ids[2], Ct); // evicts ids[1]
        Assert.Equal(2, cache.Count);
        int before = inner.Gets;
        await cache.GetAsync(Part, ids[0], Ct);
        Assert.Equal(before, inner.Gets);
        await cache.GetAsync(Part, ids[1], Ct);
        Assert.Equal(before + 1, inner.Gets);
    }

    private sealed class CountingStore : IMaterialStore
    {
        private readonly InMemoryMaterialStore inner = new();

        public int Gets { get; private set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken) => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        {
            Gets++;
            return inner.GetAsync(partition, id, cancellationToken);
        }

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken) => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }
}
