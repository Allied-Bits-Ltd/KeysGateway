using KeysGateway.Kmip.Translations;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// The source addresses of clients that authenticated recently and may use the handshake slots kept for known clients.
/// Not thread-safe: the listener calls it under its handshake lock.
/// </summary>
/// <remarks>
/// The list is bounded, and any certificate that matches a client rule can add to it, so it has two parts. A new address
/// starts as <em>recent</em>. An address seen again in a session at least <see cref="EstablishedAfter"/> after it was
/// first added becomes <em>established</em>. When the list is full, a new address takes the place of the recent (or
/// expired) address that was used longest ago; established addresses are never dropped for a new one. At most three
/// quarters of the list are established; beyond that, the established address used longest ago becomes recent again but
/// stays in the list. So a burst of new addresses, however large, replaces only recent addresses, and an attacker who
/// wants to push out an established client must keep thousands of addresses authenticating for longer than
/// <see cref="EstablishedAfter"/>.
/// </remarks>
internal sealed class KnownClientAddresses
{
    /// <summary>How many addresses the list holds by default.</summary>
    internal const int DefaultCapacity = 4096;

    /// <summary>How long after its last session an address still counts as known.</summary>
    internal static readonly TimeSpan Retention = TimeSpan.FromHours(24);

    /// <summary>How long after it was first added an address that is seen again becomes established.</summary>
    internal static readonly TimeSpan EstablishedAfter = TimeSpan.FromHours(1);

    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private readonly TimeProvider time;
    private readonly ILogger logger;
    private int established;

    /// <summary>Initializes a new instance of the <see cref="KnownClientAddresses"/> class.</summary>
    /// <param name="capacity">How many addresses the list holds; at least 4.</param>
    /// <param name="time">The clock.</param>
    /// <param name="logger">The logger, or <see langword="null"/> for none.</param>
    public KnownClientAddresses(int capacity, TimeProvider time, ILogger? logger = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 4);
        ArgumentNullException.ThrowIfNull(time);
        Capacity = capacity;
        EstablishedCapacity = capacity * 3 / 4;
        this.time = time;
        this.logger = logger ?? NullLogger.Instance;
    }

    /// <summary>Gets how many addresses the list holds at most.</summary>
    public int Capacity { get; }

    /// <summary>Gets how many of them may be established at most: three quarters.</summary>
    public int EstablishedCapacity { get; }

    /// <summary>Gets how many addresses the list holds.</summary>
    public int Count => entries.Count;

    /// <summary>Gets how many of them are established.</summary>
    public int EstablishedCount => established;

    /// <summary>Gets whether a client from this address authenticated within the last 24 hours.</summary>
    /// <param name="address">The address key.</param>
    /// <returns><see langword="true"/> if the address is known.</returns>
    public bool IsKnown(string address)
        => entries.TryGetValue(address, out Entry? entry) && time.GetElapsedTime(entry.LastSeen) < Retention;

    /// <summary>Gets whether the address is known and established; for tests.</summary>
    /// <param name="address">The address key.</param>
    /// <returns><see langword="true"/> if the address is established.</returns>
    internal bool IsEstablished(string address) => IsKnown(address) && entries[address].Established;

    /// <summary>Records a session of an authenticated client from this address.</summary>
    /// <param name="address">The address key.</param>
    public void Remember(string address)
    {
        long now = time.GetTimestamp();
        if (entries.TryGetValue(address, out Entry? entry))
        {
            if (time.GetElapsedTime(entry.LastSeen, now) >= Retention)
            {
                // Unused for a day: it starts again as a new address.
                SetEstablished(entry, false);
                entry.FirstSeen = now;
            }
            else if (!entry.Established && time.GetElapsedTime(entry.FirstSeen, now) >= EstablishedAfter)
            {
                Establish(address, entry);
            }

            entry.LastSeen = now;
            return;
        }

        if (entries.Count >= Capacity)
        {
            DropOne(address, now);
        }

        entries[address] = new Entry { FirstSeen = now, LastSeen = now };
        logger.LogKnownAddressAdded(address, entries.Count);
    }

    /// <summary>Forgets every address.</summary>
    /// <returns>How many addresses were forgotten.</returns>
    public int Clear()
    {
        int count = entries.Count;
        entries.Clear();
        established = 0;
        return count;
    }

    private void Establish(string address, Entry entry)
    {
        if (established >= EstablishedCapacity)
        {
            // The established part is full: the established address used longest ago becomes recent again.
            KeyValuePair<string, Entry> oldest = entries.Where(e => e.Value.Established).MinBy(e => e.Value.LastSeen);
            SetEstablished(oldest.Value, false);
            logger.LogKnownAddressNoLongerEstablished(oldest.Key, EstablishedCapacity);
        }

        SetEstablished(entry, true);
        logger.LogKnownAddressEstablished(address, established, EstablishedCapacity);
    }

    // Makes room for a new address: drops the recent or expired address used longest ago. There is always one, since at
    // most three quarters of the list are established.
    private void DropOne(string newAddress, long now)
    {
        KeyValuePair<string, Entry> victim = entries
            .Where(e => !e.Value.Established || time.GetElapsedTime(e.Value.LastSeen, now) >= Retention)
            .MinBy(e => e.Value.LastSeen);
        entries.Remove(victim.Key);
        SetEstablished(victim.Value, false);
        logger.LogKnownAddressDropped(victim.Key, Math.Round(time.GetElapsedTime(victim.Value.LastSeen, now).TotalMinutes, 2), newAddress);
    }

    private void SetEstablished(Entry entry, bool value)
    {
        if (entry.Established != value)
        {
            entry.Established = value;
            established += value ? 1 : -1;
        }
    }

    private sealed class Entry
    {
        public long FirstSeen { get; set; }

        public long LastSeen { get; set; }

        public bool Established { get; set; }
    }
}
