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
/// <item>Plaintext stays in process memory for up to the TTL, which widens the exposure to memory dumps; keep it off
/// unless KEK latency or availability requires it, and disable core dumps on gateway hosts.</item>
/// </list>
/// </remarks>
public sealed class PlaintextCache : IDisposable
{
    /// <summary>The longest allowed TTL.</summary>
    public static readonly TimeSpan MaxTtl = TimeSpan.FromSeconds(300);

    private readonly Dictionary<(NamespaceId Ns, string RecordId), Entry> entries = [];
    private readonly Lock sync = new();
    private readonly TimeProvider time;
    private readonly int capacity;

    /// <summary>Initializes a new instance of the <see cref="PlaintextCache"/> class.</summary>
    /// <param name="ttl">How long an entry lives: more than zero and at most <see cref="MaxTtl"/>.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="capacity">The maximum number of entries; the oldest is evicted first.</param>
    public PlaintextCache(TimeSpan ttl, TimeProvider time, int capacity = 10_000)
    {
        if (ttl <= TimeSpan.Zero || ttl > MaxTtl)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), ttl, CoreMessages.PlaintextCacheTtlOutOfRange.CurrentValue);
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        Ttl = ttl;
        this.time = time;
        this.capacity = capacity;
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <summary>Gets the entry lifetime.</summary>
    public TimeSpan Ttl { get; }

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

            if (time.GetUtcNow() >= entry.Expires)
            {
                entries.Remove((ns, recordId));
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
    public void Put(NamespaceId ns, string recordId, ReadOnlySpan<byte> material)
    {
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
                    KeyValuePair<(NamespaceId, string), Entry> oldest = entries.MinBy(e => e.Value.Expires);
                    entries.Remove(oldest.Key);
                    CryptographicOperations.ZeroMemory(oldest.Value.Data);
                    evicted = 1;
                    Logger.LogPlaintextCacheEvicted(oldest.Key.Item2, oldest.Key.Item1.Value);
                }

                Logger.LogPlaintextCacheFull(capacity, expired, evicted);
            }

            entries[(ns, recordId)] = new Entry(data, now + Ttl);
        }

        Logger.LogPlaintextCacheStored(recordId, ns.Value, (int)Ttl.TotalSeconds);
    }

    /// <summary>Removes one entry (for example after a destroy).</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="recordId">The material record.</param>
    public void Remove(NamespaceId ns, string recordId)
    {
        lock (sync)
        {
            if (entries.Remove((ns, recordId), out Entry? old))
            {
                CryptographicOperations.ZeroMemory(old.Data);
                Logger.LogPlaintextCacheRemoved(recordId, ns.Value);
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

            Logger.LogPlaintextCacheCleared(entries.Count);
            entries.Clear();
        }
    }

    private int EvictExpired(DateTimeOffset now)
    {
        List<KeyValuePair<(NamespaceId, string), Entry>> expired = entries.Where(e => now >= e.Value.Expires).ToList();
        foreach (KeyValuePair<(NamespaceId, string), Entry> entry in expired)
        {
            entries.Remove(entry.Key);
            CryptographicOperations.ZeroMemory(entry.Value.Data);
        }

        return expired.Count;
    }

    private sealed record Entry(byte[] Data, DateTimeOffset Expires);
}
