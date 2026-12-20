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
/// scheduled for deletion or tagged as destroyed through this instance, both before and after the backend call, and a
/// read whose backend call overlapped such a removal does not insert its result; other instances drop theirs on
/// eviction, which is harmless because the metadata state is checked before the material is used.
/// </remarks>
public sealed class CachingMaterialStore : IMaterialStore, IBackendHealthCheck
{
    /// <summary>The largest record kept (64 KiB); larger records, such as big KV secrets, are not cached.</summary>
    public const int MaxRecordBytes = 64 * 1024;

    /// <summary>The default bound of the cached records in bytes (64 MiB).</summary>
    public const long DefaultMaxBytes = 64L * 1024 * 1024;

    private readonly IMaterialStore inner;
    private readonly int capacity;
    private readonly long maxBytes;
    private readonly Dictionary<(string Ns, string Id), LinkedListNode<Entry>> map = [];
    private readonly LinkedList<Entry> order = new();
    private readonly Lock sync = new();
    private long bytes;
    private long removals;
    private bool reportedFull;

    /// <summary>Initializes a new instance of the <see cref="CachingMaterialStore"/> class.</summary>
    /// <param name="inner">The store to cache.</param>
    /// <param name="capacity">The maximum number of cached records (default 10,000).</param>
    public CachingMaterialStore(IMaterialStore inner, int capacity = 10_000)
        : this(inner, capacity, DefaultMaxBytes)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="CachingMaterialStore"/> class with a bound in bytes.</summary>
    /// <param name="inner">The store to cache.</param>
    /// <param name="capacity">The maximum number of records; the least recently used is evicted first.</param>
    /// <param name="maxBytes">The maximum size of the cached records in total; the least recently used are evicted first.</param>
    public CachingMaterialStore(IMaterialStore inner, int capacity, long maxBytes)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);
        this.inner = inner;
        this.capacity = capacity;
        this.maxBytes = maxBytes;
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
        ArgumentNullException.ThrowIfNull(record);
        long seen = Interlocked.Read(ref removals);
        await inner.PutAsync(partition, id, record, cancellationToken).ConfigureAwait(false);
        Add(partition, id, record, seen);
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
        long seen = Interlocked.Read(ref removals);
        ProtectedRecord? record = await inner.GetAsync(partition, id, cancellationToken).ConfigureAwait(false);
        if (record is not null)
        {
            // A destroy (or deletion) that ran while this read was in flight must not see its record put back.
            Add(partition, id, record, seen);
        }
        else
        {
            Logger.LogMaterialCacheNotFound(id.Value, partition.Namespace.Value, inner.Capabilities.ProviderName);
        }

        return record;
    }

    /// <inheritdoc/>
    public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        Remove(partition, id, nameof(ScheduleDeletionAsync));
        try
        {
            return await inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // A read that started after the first removal but before the backend changed may have cached the record
            // again: remove it once more, and make every read still in flight skip its insert.
            Remove(partition, id, nameof(ScheduleDeletionAsync));
        }
    }

    /// <inheritdoc/>
    public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        => inner.CancelDeletionAsync(partition, id, cancellationToken);

    /// <inheritdoc/>
    public async Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        Remove(partition, id, nameof(MarkDestroyedAsync));
        try
        {
            await inner.MarkDestroyedAsync(partition, id, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // As in ScheduleDeletionAsync: a read that overlapped the backend call must not leave the old record cached.
            Remove(partition, id, nameof(MarkDestroyedAsync));
        }
    }

    /// <inheritdoc/>
    public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken)
        => inner.ListAsync(partition, cancellationToken);

    /// <inheritdoc/>
    public Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
        => inner is IBackendHealthCheck check
            ? check.CheckHealthAsync(cancellationToken)
            : Task.FromResult(new BackendHealth(BackendHealthStatus.Healthy, inner.Capabilities.ProviderName, []));

    private void Add(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, long seenRemovals)
    {
        if (record.Payload.Length > MaxRecordBytes)
        {
            return;
        }

        (string, string) key = (partition.Namespace.Value, id.Value);
        List<(string Ns, string Id)>? evicted = null;
        bool firstFull = false;
        lock (sync)
        {
            if (Interlocked.Read(ref removals) != seenRemovals)
            {
                return;
            }

            if (map.TryGetValue(key, out LinkedListNode<Entry>? existing))
            {
                order.Remove(existing);
                bytes -= existing.Value.Record.Payload.Length;
            }

            LinkedListNode<Entry> node = order.AddFirst(new Entry(key, record));
            map[key] = node;
            bytes += record.Payload.Length;
            while ((map.Count > capacity || bytes > maxBytes) && order.Last is { } last)
            {
                order.RemoveLast();
                map.Remove(last.Value.Key);
                bytes -= last.Value.Record.Payload.Length;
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
            Interlocked.Increment(ref removals);
            removed = map.Remove((partition.Namespace.Value, id.Value), out LinkedListNode<Entry>? node);
            if (removed)
            {
                order.Remove(node!);
                bytes -= node!.Value.Record.Payload.Length;
            }
        }

        if (removed)
        {
            Logger.LogMaterialCacheRemoved(id.Value, partition.Namespace.Value, operation);
        }
    }

    private sealed record Entry((string Ns, string Id) Key, ProtectedRecord Record);
}
