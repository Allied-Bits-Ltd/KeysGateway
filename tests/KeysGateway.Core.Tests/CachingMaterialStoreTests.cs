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
    public async Task The_cache_is_bounded_in_bytes_and_skips_large_records()
    {
        // A bound by records alone let 1 MiB records fill gigabytes.
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner, capacity: 100, maxBytes: 1000);
        await cache.PutAsync(Part, MaterialRecordId.New(), new ProtectedRecord(1, new byte[CachingMaterialStore.MaxRecordBytes + 1]), Ct);
        Assert.Equal(0, cache.Count);
        for (int i = 0; i < 5; i++)
        {
            await cache.PutAsync(Part, MaterialRecordId.New(), new ProtectedRecord(1, new byte[300]), Ct);
        }

        Assert.Equal(3, cache.Count);
    }

    [Fact]
    public async Task A_read_that_overlaps_a_destroy_is_not_cached()
    {
        // The record read before MarkDestroyed completed must not be put back into the cache.
        CountingStore inner = new();
        CachingMaterialStore cache = new(inner);
        MaterialRecordId id = MaterialRecordId.New();
        await inner.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        inner.DuringGet = () => cache.MarkDestroyedAsync(Part, id, Ct).GetAwaiter().GetResult();
        Assert.NotNull(await cache.GetAsync(Part, id, Ct));
        Assert.Equal(0, cache.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_read_while_the_backend_destroys_does_not_leave_the_old_record_cached(bool schedule)
    {
        // The entry was removed only before the backend call: a read that started after the
        // removal, while the backend had not yet changed the record, put the old record back for good.
        GatedStore inner = new();
        CachingMaterialStore cache = new(inner);
        MaterialRecordId id = MaterialRecordId.New();
        inner.Records[id] = new ProtectedRecord(1, new byte[] { 1, 2, 3 });

        Task change = schedule ? cache.ScheduleDeletionAsync(Part, id, DeletionMode.Purge, Ct) : cache.MarkDestroyedAsync(Part, id, Ct);
        await inner.Entered.Task.WaitAsync(Ct); // the backend call is in progress
        Assert.NotNull(await cache.GetAsync(Part, id, Ct)); // a concurrent read still sees the old record
        inner.Release.SetResult();
        await change;

        Assert.Equal(0, cache.Count);
        Assert.Null(await cache.GetAsync(Part, id, Ct)); // read from the backend again, not from the cache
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

    // A store whose deletion and destruction wait for the test, and then remove the record.
    private sealed class GatedStore : IMaterialStore
    {
        public Dictionary<MaterialRecordId, ProtectedRecord> Records { get; } = [];

        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public MaterialStoreCapabilities Capabilities => new InMemoryMaterialStore().Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
        {
            Records[id] = record;
            return Task.CompletedTask;
        }

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => Task.FromResult(Records.TryGetValue(id, out ProtectedRecord? record) ? record : null);

        public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
        {
            await GoneAsync(id, cancellationToken);
            return null;
        }

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => Task.FromResult(false);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => GoneAsync(id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => AsyncEnumerable.Empty<MaterialRecordInfo>();

        private async Task GoneAsync(MaterialRecordId id, CancellationToken cancellationToken)
        {
            Entered.SetResult();
            await Release.Task.WaitAsync(cancellationToken);
            Records.Remove(id);
        }
    }

    private sealed class CountingStore : IMaterialStore
    {
        private readonly InMemoryMaterialStore inner = new();

        public int Gets { get; private set; }

        public Action? DuringGet { get; set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        // Records over the in-memory store's limit are kept aside, so that large records can be tested.
        private readonly Dictionary<MaterialRecordId, ProtectedRecord> large = [];

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
        {
            if (record.Payload.Length > inner.Capabilities.MaxRecordSize)
            {
                large[id] = record;
                return Task.CompletedTask;
            }

            return inner.PutAsync(partition, id, record, cancellationToken);
        }

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        {
            Gets++;
            Action? during = DuringGet;
            DuringGet = null;
            Task<ProtectedRecord?> read = large.TryGetValue(id, out ProtectedRecord? big) ? Task.FromResult<ProtectedRecord?>(big) : inner.GetAsync(partition, id, cancellationToken);
            during?.Invoke();
            return read;
        }

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken) => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }
}
