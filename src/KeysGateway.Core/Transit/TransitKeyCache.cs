using System.Security.Cryptography;
using KeysGateway.Core.Translations;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Transit;

/// <summary>
/// The short-lived cache of unwrapped Transit key versions. It absorbs the cost of unwrapping a version's material for
/// every request; it never replaces the key document check, which is read fresh for every request.
/// </summary>
/// <remarks>
/// <para>Entries are keyed by namespace and material record, live for the TTL, and are held in pinned arrays that are
/// zeroed on eviction, on expiry and on <see cref="Dispose"/>. A timer zeroes expired entries every
/// <see cref="SweepPeriod"/> whether or not they are read again, so unwrapped material stays in memory for at most the TTL
/// plus that period. When the cache is full, expired entries go first and then the entry that was stored first.</para>
/// <para>Ages are measured on the monotonic clock of the time provider (<see cref="TimeProvider.GetTimestamp"/>), not on the
/// wall clock: setting the system clock back does not keep an entry longer than the TTL.</para>
/// <para>All entries have the same TTL, so they expire in the order they were stored. The entries are kept in that order,
/// and the sweep and the eviction at capacity take them from the front: their cost depends on the number of entries
/// removed, not on the number held. A TTL of zero or a capacity of zero turns the cache off.</para>
/// </remarks>
public sealed class TransitKeyCache : IDisposable
{
    /// <summary>The largest allowed capacity.</summary>
    public const int MaxCapacity = 1_000_000;

    /// <summary>The longest allowed TTL.</summary>
    public static readonly TimeSpan MaxTtl = TimeSpan.FromHours(24);

    private static readonly TimeSpan MinSweepPeriod = TimeSpan.FromMilliseconds(250);

    // The entries by key, and the same entries in the order they were stored (oldest first).
    private readonly Dictionary<(NamespaceId Ns, string RecordId), LinkedListNode<Entry>> entries = [];
    private readonly LinkedList<Entry> order = new();
    private readonly Lock sync = new();
    private readonly TimeProvider time;
    private readonly TimeSpan ttl;
    private readonly int capacity;
    private readonly ITimer? sweeper;

    /// <summary>Initializes a new instance of the <see cref="TransitKeyCache"/> class.</summary>
    /// <param name="ttl">How long an entry lives: zero (cache off) to <see cref="MaxTtl"/>.</param>
    /// <param name="time">The time provider; its timer sweeps expired entries.</param>
    /// <param name="capacity">The maximum number of entries, zero (cache off) to <see cref="MaxCapacity"/>.</param>
    public TransitKeyCache(TimeSpan ttl, TimeProvider time, int capacity = 10_000)
    {
        if (ttl < TimeSpan.Zero || ttl > MaxTtl)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), ttl, CoreMessages.TransitKeyCacheTtlOutOfRange.CurrentValue);
        }

        if (capacity < 0 || capacity > MaxCapacity)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), capacity, CoreMessages.TransitKeyCacheCapacityOutOfRange.CurrentValue);
        }

        ArgumentNullException.ThrowIfNull(time);
        this.ttl = ttl;
        this.time = time;
        this.capacity = capacity;

        // A sweep once per TTL would leave an entry that expires just after a sweep in memory for almost two TTLs; a sweep
        // every quarter of the TTL (at most every 250 ms) bounds its life to the TTL plus a quarter.
        TimeSpan quarter = ttl / 4;
        SweepPeriod = quarter < MinSweepPeriod ? MinSweepPeriod : quarter;
        if (Enabled)
        {
            sweeper = time.CreateTimer(_ => Sweep(), null, SweepPeriod, SweepPeriod);
        }
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material.
    /// </summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>Gets a value indicating whether the cache stores anything (the TTL and the capacity are more than zero).</summary>
    public bool Enabled => ttl > TimeSpan.Zero && capacity > 0;

    /// <summary>
    /// Gets how often expired entries are zeroed: a quarter of the TTL, at least 250 milliseconds. Unwrapped material
    /// stays in memory for at most the TTL plus this period.
    /// </summary>
    public TimeSpan SweepPeriod { get; }

    /// <summary>Gets the number of entries held, expired ones included until they are swept, looked up or evicted.</summary>
    public int Count
    {
        get
        {
            lock (sync)
            {
                return entries.Count;
            }
        }
    }

    /// <summary>Returns a copy of cached material, or <see langword="null"/>.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    /// <returns>A copy the caller disposes, or <see langword="null"/>.</returns>
    public KeyMaterial? TryGet(NamespaceId ns, string recordId)
    {
        if (!Enabled)
        {
            return null;
        }

        lock (sync)
        {
            if (!entries.TryGetValue((ns, recordId), out LinkedListNode<Entry>? node))
            {
                Logger.LogTransitKeyCacheMiss(recordId, ns.Value);
                return null;
            }

            if (Expired(node.Value))
            {
                Drop(node);
                Logger.LogTransitKeyCacheExpired(recordId, ns.Value);
                return null;
            }

            Logger.LogTransitKeyCacheHit(recordId, ns.Value);
            return KeyMaterial.CopyFrom(node.Value.Data);
        }
    }

    /// <summary>Stores a copy of unwrapped material.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    /// <param name="material">The material; copied.</param>
    public void Put(NamespaceId ns, string recordId, ReadOnlySpan<byte> material)
    {
        if (!Enabled)
        {
            return;
        }

        byte[] data = GC.AllocateArray<byte>(material.Length, pinned: true);
        material.CopyTo(data);
        lock (sync)
        {
            if (entries.TryGetValue((ns, recordId), out LinkedListNode<Entry>? old))
            {
                Drop(old);
            }

            if (entries.Count >= capacity)
            {
                int expired = EvictExpired();
                int evicted = 0;
                if (entries.Count >= capacity && order.First is { } oldest)
                {
                    Drop(oldest);
                    evicted = 1;
                    Logger.LogTransitKeyCacheEvicted(oldest.Value.Key.RecordId, oldest.Value.Key.Ns.Value);
                }

                Logger.LogTransitKeyCacheFull(capacity, expired, evicted);
            }

            // Taken under the lock, so that the stored order is also the order of the timestamps.
            entries[(ns, recordId)] = order.AddLast(new Entry((ns, recordId), data, time.GetTimestamp()));
        }

        Logger.LogTransitKeyCacheStored(recordId, ns.Value, (int)ttl.TotalSeconds);
    }

    /// <summary>Zeroes and removes the expired entries. A timer calls it every <see cref="SweepPeriod"/>.</summary>
    /// <returns>The number of entries removed.</returns>
    public int Sweep()
    {
        int count;
        lock (sync)
        {
            count = EvictExpired();
        }

        if (count > 0)
        {
            Logger.LogTransitKeyCacheSwept(count);
        }

        return count;
    }

    /// <summary>Removes one entry.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    public void Remove(NamespaceId ns, string recordId)
    {
        lock (sync)
        {
            if (entries.TryGetValue((ns, recordId), out LinkedListNode<Entry>? old))
            {
                Drop(old);
                Logger.LogTransitKeyCacheRemoved(recordId, ns.Value);
            }
        }
    }

    /// <summary>Zeroes and removes every entry.</summary>
    public void Dispose()
    {
        sweeper?.Dispose();
        lock (sync)
        {
            foreach (Entry entry in order)
            {
                CryptographicOperations.ZeroMemory(entry.Data);
            }

            Logger.LogTransitKeyCacheCleared(entries.Count);
            entries.Clear();
            order.Clear();
        }
    }

    // Removes the expired entries from the front of the stored order. The timestamps are monotonic and taken in that
    // order, so the entries expire in it.
    private int EvictExpired()
    {
        int count = 0;
        while (order.First is { } first && Expired(first.Value))
        {
            Drop(first);
            count++;
        }

        return count;
    }

    private void Drop(LinkedListNode<Entry> node)
    {
        entries.Remove(node.Value.Key);
        order.Remove(node);
        CryptographicOperations.ZeroMemory(node.Value.Data);
    }

    private bool Expired(Entry entry) => time.GetElapsedTime(entry.Stored) >= ttl;

    // Stored is a TimeProvider timestamp (monotonic), not a time of day.
    private sealed record Entry((NamespaceId Ns, string RecordId) Key, byte[] Data, long Stored);
}
