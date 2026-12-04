using KeysGateway.Core.Translations;
using KeysGateway.Health;
using KeysGateway.Storage;

namespace KeysGateway.Core.Storage;

/// <summary>
/// Caches material records in memory. Records are immutable and encrypted, so caching them is safe:
/// the cache holds ciphertext only, never plaintext, and every read still goes through the metadata store (state,
/// MACs) and the key protector (unwrap) first.
/// </summary>
/// <remarks>
/// The cache is bounded by entry count with least-recently-used eviction. Entries are removed when a record is
/// scheduled for deletion or tagged as destroyed through this instance; other instances drop theirs on eviction, which
/// is harmless because the metadata state is checked before the material is used.
/// </remarks>
public sealed class CachingMaterialStore : IMaterialStore, IBackendHealthCheck
{
    private readonly IMaterialStore inner;
    private readonly int capacity;
    private readonly Dictionary<(string Ns, string Id), LinkedListNode<Entry>> map = [];
    private readonly LinkedList<Entry> order = new();
    private readonly Lock sync = new();
    private bool reportedFull;

    /// <summary>Initializes a new instance of the <see cref="CachingMaterialStore"/> class.</summary>
    /// <param name="inner">The store to cache.</param>
    /// <param name="capacity">The maximum number of cached records (default 10,000).</param>
    public CachingMaterialStore(IMaterialStore inner, int capacity = 10_000)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        this.inner = inner;
        this.capacity = capacity;
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <inheritdoc/>
    public MaterialStoreCapabilities Capabilities => inner.Capabilities;

    /// <summary>Gets the wrapped store (for administration, for example backups of a SQLite material store).</summary>
    public IMaterialStore Inner => inner;

    /// <summary>Gets the number of cached records.</summary>
    public int Count
    {
        get
        {
            lock (sync)
            {
                return map.Count;
            }
        }
    }

    /// <inheritdoc/>
    public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
    {
        await inner.PutAsync(partition, id, record, cancellationToken).ConfigureAwait(false);
        Add(partition, id, record);
    }

    /// <inheritdoc/>
    public async Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        (string, string) key = (partition.Namespace.Value, id.Value);
        lock (sync)
        {
            if (map.TryGetValue(key, out LinkedListNode<Entry>? node))
            {
                order.Remove(node);
                order.AddFirst(node);
                Logger.LogMaterialCacheHit(id.Value, partition.Namespace.Value);
                return node.Value.Record;
            }
        }

        Logger.LogMaterialCacheMiss(id.Value, partition.Namespace.Value, inner.Capabilities.ProviderName);
        ProtectedRecord? record = await inner.GetAsync(partition, id, cancellationToken).ConfigureAwait(false);
        if (record is not null)
        {
            Add(partition, id, record);
        }
        else
        {
            Logger.LogMaterialCacheNotFound(id.Value, partition.Namespace.Value, inner.Capabilities.ProviderName);
        }

        return record;
    }

    /// <inheritdoc/>
    public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        Remove(partition, id, nameof(ScheduleDeletionAsync));
        return inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        => inner.CancelDeletionAsync(partition, id, cancellationToken);

    /// <inheritdoc/>
    public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        Remove(partition, id, nameof(MarkDestroyedAsync));
        return inner.MarkDestroyedAsync(partition, id, cancellationToken);
    }

    /// <inheritdoc/>
    public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken)
        => inner.ListAsync(partition, cancellationToken);

    /// <inheritdoc/>
    public Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
        => inner is IBackendHealthCheck check
            ? check.CheckHealthAsync(cancellationToken)
            : Task.FromResult(new BackendHealth(BackendHealthStatus.Healthy, inner.Capabilities.ProviderName, []));

    private void Add(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record)
    {
        (string, string) key = (partition.Namespace.Value, id.Value);
        List<(string Ns, string Id)>? evicted = null;
        bool firstFull = false;
        lock (sync)
        {
            if (map.TryGetValue(key, out LinkedListNode<Entry>? existing))
            {
                order.Remove(existing);
            }

            LinkedListNode<Entry> node = order.AddFirst(new Entry(key, record));
            map[key] = node;
            while (map.Count > capacity && order.Last is { } last)
            {
                order.RemoveLast();
                map.Remove(last.Value.Key);
                (evicted ??= []).Add(last.Value.Key);
                firstFull |= !reportedFull;
                reportedFull = true;
            }
        }

        if (firstFull)
        {
            Logger.LogMaterialCacheFull(capacity);
        }

        foreach ((string ns, string recordId) in evicted ?? [])
        {
            Logger.LogMaterialCacheEvicted(recordId, ns);
        }
    }

    private void Remove(MaterialPartition partition, MaterialRecordId id, string operation)
    {
        bool removed;
        lock (sync)
        {
            removed = map.Remove((partition.Namespace.Value, id.Value), out LinkedListNode<Entry>? node);
            if (removed)
            {
                order.Remove(node!);
            }
        }

        if (removed)
        {
            Logger.LogMaterialCacheRemoved(id.Value, partition.Namespace.Value, operation);
        }
    }

    private sealed record Entry((string Ns, string Id) Key, ProtectedRecord Record);
}
