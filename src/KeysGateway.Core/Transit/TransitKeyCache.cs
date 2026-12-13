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
/// Entries are keyed by namespace and material record, live for at most the TTL, and are held in pinned arrays that are
/// zeroed on eviction, on expiry and on <see cref="Dispose"/>. When the cache is full, expired entries go first and
/// then the entry that was stored first. A TTL of zero or a capacity of zero turns the cache off.
/// </remarks>
public sealed class TransitKeyCache : IDisposable
{
    /// <summary>The largest allowed capacity.</summary>
    public const int MaxCapacity = 1_000_000;

    /// <summary>The longest allowed TTL.</summary>
    public static readonly TimeSpan MaxTtl = TimeSpan.FromHours(24);

    private readonly Dictionary<(NamespaceId Ns, string RecordId), Entry> entries = [];
    private readonly Lock sync = new();
    private readonly TimeProvider time;
    private readonly TimeSpan ttl;
    private readonly int capacity;

    /// <summary>Initializes a new instance of the <see cref="TransitKeyCache"/> class.</summary>
    /// <param name="ttl">How long an entry lives: zero (cache off) to <see cref="MaxTtl"/>.</param>
    /// <param name="time">The time provider.</param>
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

        this.ttl = ttl;
        this.time = time;
        this.capacity = capacity;
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material.
    /// </summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>Gets a value indicating whether the cache stores anything (the TTL and the capacity are more than zero).</summary>
    public bool Enabled => ttl > TimeSpan.Zero && capacity > 0;

    /// <summary>Gets the number of entries held, expired ones included until they are looked up or evicted.</summary>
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
            if (!entries.TryGetValue((ns, recordId), out Entry? entry))
            {
                Logger.LogTransitKeyCacheMiss(recordId, ns.Value);
                return null;
            }

            if (time.GetUtcNow() >= entry.Expires)
            {
                entries.Remove((ns, recordId));
                CryptographicOperations.ZeroMemory(entry.Data);
                Logger.LogTransitKeyCacheExpired(recordId, ns.Value);
                return null;
            }

            Logger.LogTransitKeyCacheHit(recordId, ns.Value);
            return KeyMaterial.CopyFrom(entry.Data);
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
        DateTimeOffset now = time.GetUtcNow();
        lock (sync)
        {
            if (entries.Remove((ns, recordId), out Entry? old))
            {
                CryptographicOperations.ZeroMemory(old.Data);
            }

            if (entries.Count >= capacity)
            {
                int expired = EvictExpired(now);
                int evicted = 0;
                if (entries.Count >= capacity)
                {
                    KeyValuePair<(NamespaceId Ns, string RecordId), Entry> oldest = entries.MinBy(e => e.Value.Expires);
                    entries.Remove(oldest.Key);
                    CryptographicOperations.ZeroMemory(oldest.Value.Data);
                    evicted = 1;
                    Logger.LogTransitKeyCacheEvicted(oldest.Key.RecordId, oldest.Key.Ns.Value);
                }

                Logger.LogTransitKeyCacheFull(capacity, expired, evicted);
            }

            entries[(ns, recordId)] = new Entry(data, now + ttl);
        }

        Logger.LogTransitKeyCacheStored(recordId, ns.Value, (int)ttl.TotalSeconds);
    }

    /// <summary>Removes one entry.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    public void Remove(NamespaceId ns, string recordId)
    {
        lock (sync)
        {
            if (entries.Remove((ns, recordId), out Entry? old))
            {
                CryptographicOperations.ZeroMemory(old.Data);
                Logger.LogTransitKeyCacheRemoved(recordId, ns.Value);
            }
        }
    }

    /// <summary>Zeroes and removes every entry.</summary>
    public void Dispose()
    {
        lock (sync)
        {
            foreach (Entry entry in entries.Values)
            {
                CryptographicOperations.ZeroMemory(entry.Data);
            }

            Logger.LogTransitKeyCacheCleared(entries.Count);
            entries.Clear();
        }
    }

    private int EvictExpired(DateTimeOffset now)
    {
        List<KeyValuePair<(NamespaceId Ns, string RecordId), Entry>> expired = [.. entries.Where(e => now >= e.Value.Expires)];
        foreach (KeyValuePair<(NamespaceId Ns, string RecordId), Entry> entry in expired)
        {
            entries.Remove(entry.Key);
            CryptographicOperations.ZeroMemory(entry.Value.Data);
        }

        return expired.Count;
    }

    private sealed record Entry(byte[] Data, DateTimeOffset Expires);
}
