using System.Security.Cryptography;
using KeysGateway.Core.Translations;

namespace KeysGateway.Core.Storage;

/// <summary>
/// The optional short-lived cache of decrypted material (off by default, 0–300 seconds). It absorbs bursts
/// of reads and short outages of the KEK service; it never replaces the metadata checks.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Entries are keyed by namespace and material record, live for at most <see cref="Ttl"/>, and are held in
/// pinned arrays that are zeroed on eviction and on <see cref="Dispose"/>.</item>
/// <item>The services still read metadata fresh for every request (state, permissions, destroy), and verify cached
/// bytes against the metadata's material MAC before returning them.</item>
/// <item>Plaintext stays in process memory for up to the TTL plus <see cref="SweepPeriod"/>, which widens the exposure to memory dumps; keep it off
/// unless KEK latency or availability requires it, and disable core dumps on gateway hosts.</item>
/// <item>Ages are measured on the monotonic clock of the time provider (<see cref="TimeProvider.GetTimestamp"/>), not on
/// the wall clock: setting the system clock back does not keep an entry longer than the TTL.</item>
/// </list>
/// </remarks>
public sealed class PlaintextCache : IDisposable
{
    /// <summary>The largest plaintext kept (64 KiB); larger values, such as big KV secrets, are not cached.</summary>
    public const int MaxEntryBytes = 64 * 1024;

    /// <summary>The default bound of the cached plaintext in bytes (64 MiB).</summary>
    public const long DefaultMaxBytes = 64L * 1024 * 1024;

    private const int MaxRemembered = 10_000;

    /// <summary>The longest allowed TTL.</summary>
    public static readonly TimeSpan MaxTtl = TimeSpan.FromSeconds(300);

    private readonly Dictionary<(NamespaceId Ns, string RecordId), Entry> entries = [];
    private readonly Lock sync = new();
    private readonly TimeProvider time;
    private readonly int capacity;
    private readonly long maxBytes;
    private readonly ITimer sweeper;
    private readonly HashSet<(NamespaceId Ns, string RecordId)> removed = [];
    private readonly Queue<(NamespaceId Ns, string RecordId)> removedOrder = new();
    private long bytes;
    private long generation;

    /// <summary>Initializes a new instance of the <see cref="PlaintextCache"/> class.</summary>
    /// <param name="ttl">How long an entry lives: more than zero and at most <see cref="MaxTtl"/>.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="capacity">The maximum number of entries; the oldest is evicted first.</param>
    public PlaintextCache(TimeSpan ttl, TimeProvider time, int capacity = 10_000)
        : this(ttl, time, capacity, DefaultMaxBytes)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="PlaintextCache"/> class with a bound in bytes.</summary>
    /// <param name="ttl">How long an entry lives: more than zero and at most <see cref="MaxTtl"/>.</param>
    /// <param name="time">The time provider; its timer sweeps expired entries.</param>
    /// <param name="capacity">The maximum number of entries; the oldest is evicted first.</param>
    /// <param name="maxBytes">The maximum plaintext held in total; the oldest entries are evicted first.</param>
    public PlaintextCache(TimeSpan ttl, TimeProvider time, int capacity, long maxBytes)
    {
        if (ttl <= TimeSpan.Zero || ttl > MaxTtl)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), ttl, CoreMessages.PlaintextCacheTtlOutOfRange.CurrentValue);
        }

        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);
        Ttl = ttl;
        this.time = time;
        this.capacity = capacity;
        this.maxBytes = maxBytes;

        // Expired entries are zeroed by a sweep, not only when read again or when the cache is full. A sweep once per
        // TTL would leave an entry that expires just after a sweep in memory for almost two TTLs; a sweep every quarter
        // TTL bounds its life to the TTL plus a quarter.
        SweepPeriod = SweepPeriodFor(ttl);
        sweeper = time.CreateTimer(_ => Sweep(), null, SweepPeriod, SweepPeriod);
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <summary>Gets the entry lifetime.</summary>
    public TimeSpan Ttl { get; }

    /// <summary>
    /// Gets how often expired entries are zeroed: a quarter of <see cref="Ttl"/>, at least 250 milliseconds. Plaintext
    /// stays in memory for at most <see cref="Ttl"/> plus this period.
    /// </summary>
    public TimeSpan SweepPeriod { get; }

    /// <summary>
    /// Gets a number that changes whenever an entry is removed. Read it before reading material for <see cref="Put(NamespaceId, string, ReadOnlySpan{byte}, long)"/>,
    /// so that a read that overlaps a destroy does not put the destroyed material back.
    /// </summary>
    public long Generation => Interlocked.Read(ref generation);

    /// <summary>Gets the bytes of plaintext held.</summary>
    public long Bytes
    {
        get
        {
            lock (sync)
            {
                return bytes;
            }
        }
    }

    /// <summary>Gets the number of live entries.</summary>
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
        lock (sync)
        {
            if (!entries.TryGetValue((ns, recordId), out Entry? entry))
            {
                Logger.LogPlaintextCacheMiss(recordId, ns.Value);
                return null;
            }

            if (Expired(entry))
            {
                entries.Remove((ns, recordId));
                bytes -= entry.Data.Length;
                CryptographicOperations.ZeroMemory(entry.Data);
                Logger.LogPlaintextCacheExpired(recordId, ns.Value);
                return null;
            }

            Logger.LogPlaintextCacheHit(recordId, ns.Value);
            return KeyMaterial.CopyFrom(entry.Data);
        }
    }

    /// <summary>Stores a copy of decrypted material.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    /// <param name="material">The plaintext; copied.</param>
    public void Put(NamespaceId ns, string recordId, ReadOnlySpan<byte> material) => Put(ns, recordId, material, Generation);

    /// <summary>Stores a copy of decrypted material unless an entry was removed since <paramref name="seenGeneration"/>.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    /// <param name="material">The plaintext; copied.</param>
    /// <param name="seenGeneration">The <see cref="Generation"/> read before the material was read.</param>
    public void Put(NamespaceId ns, string recordId, ReadOnlySpan<byte> material, long seenGeneration)
    {
        if (material.Length > MaxEntryBytes || material.Length > maxBytes)
        {
            Logger.LogPlaintextCacheSkipped(recordId, ns.Value, material.Length, MaxEntryBytes);
            return;
        }

        byte[] data = GC.AllocateArray<byte>(material.Length, pinned: true);
        material.CopyTo(data);
        lock (sync)
        {
            if (Generation != seenGeneration || removed.Contains((ns, recordId)))
            {
                // An entry was removed (for example by a destroy) while this material was read: do not cache it.
                CryptographicOperations.ZeroMemory(data);
                Logger.LogPlaintextCacheSkipped(recordId, ns.Value, material.Length, MaxEntryBytes);
                return;
            }

            if (entries.Remove((ns, recordId), out Entry? old))
            {
                bytes -= old.Data.Length;
                CryptographicOperations.ZeroMemory(old.Data);
            }

            if (entries.Count >= capacity || bytes + data.Length > maxBytes)
            {
                int expired = EvictExpired();
                int evicted = 0;
                while ((entries.Count >= capacity || bytes + data.Length > maxBytes) && entries.Count > 0)
                {
                    KeyValuePair<(NamespaceId, string), Entry> oldest = entries.MinBy(e => e.Value.Stored);
                    entries.Remove(oldest.Key);
                    bytes -= oldest.Value.Data.Length;
                    CryptographicOperations.ZeroMemory(oldest.Value.Data);
                    evicted++;
                    Logger.LogPlaintextCacheEvicted(oldest.Key.Item2, oldest.Key.Item1.Value);
                }

                Logger.LogPlaintextCacheFull(capacity, expired, evicted);
            }

            entries[(ns, recordId)] = new Entry(data, time.GetTimestamp());
            bytes += data.Length;
        }

        Logger.LogPlaintextCacheStored(recordId, ns.Value, (int)Ttl.TotalSeconds);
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
            Logger.LogPlaintextCacheSwept(count);
        }

        return count;
    }

    /// <summary>Removes one entry (for example after a destroy).</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    public void Remove(NamespaceId ns, string recordId)
    {
        lock (sync)
        {
            Interlocked.Increment(ref generation);

            // Remember removed records for a while: a read that checked its metadata before the removal and reads the
            // material after it must not put the record back (record identifiers are never reused).
            if (removed.Add((ns, recordId)))
            {
                removedOrder.Enqueue((ns, recordId));
                if (removedOrder.Count > MaxRemembered)
                {
                    removed.Remove(removedOrder.Dequeue());
                }
            }

            if (entries.Remove((ns, recordId), out Entry? old))
            {
                bytes -= old.Data.Length;
                CryptographicOperations.ZeroMemory(old.Data);
                Logger.LogPlaintextCacheRemoved(recordId, ns.Value);
            }
        }
    }

    /// <summary>Zeroes and removes every entry.</summary>
    public void Dispose()
    {
        sweeper.Dispose();
        lock (sync)
        {
            foreach (Entry entry in entries.Values)
            {
                CryptographicOperations.ZeroMemory(entry.Data);
            }

            Logger.LogPlaintextCacheCleared(entries.Count);
            entries.Clear();
            bytes = 0;
        }
    }

    private static TimeSpan SweepPeriodFor(TimeSpan ttl)
    {
        TimeSpan quarter = ttl / 4;
        TimeSpan minimum = TimeSpan.FromMilliseconds(250);
        return quarter < minimum ? minimum : quarter;
    }

    private int EvictExpired()
    {
        List<KeyValuePair<(NamespaceId, string), Entry>> expired = entries.Where(e => Expired(e.Value)).ToList();
        foreach (KeyValuePair<(NamespaceId, string), Entry> entry in expired)
        {
            entries.Remove(entry.Key);
            bytes -= entry.Value.Data.Length;
            CryptographicOperations.ZeroMemory(entry.Value.Data);
        }

        return expired.Count;
    }

    private bool Expired(Entry entry) => time.GetElapsedTime(entry.Stored) >= Ttl;

    // Stored is a TimeProvider timestamp (monotonic), not a time of day.
    private sealed record Entry(byte[] Data, long Stored);
}
