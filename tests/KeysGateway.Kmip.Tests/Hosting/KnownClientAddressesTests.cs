using System.Globalization;

using KeysGateway.Kmip.Hosting;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Tests.Hosting;

/// <summary>
/// The list of known client addresses that may use the reserved KMIP handshake slots: a burst of new addresses must not
/// push out the clients the gateway has served for a while.
/// </summary>
public sealed class KnownClientAddressesTests : IDisposable
{
    private readonly CollectingLoggerFactory logs = new();
    private readonly ManualClock clock = new();

    public void Dispose() => logs.Dispose();

    [Fact]
    public void A_flood_of_new_matching_addresses_does_not_push_out_an_established_client()
    {
        // Any certificate that matches a client rule, in any namespace, added its address and pushed out the oldest of the
        // 4,096: a client with many addresses could flush every known client from the list.
        KnownClientAddresses known = New(KnownClientAddresses.DefaultCapacity);
        known.Remember("192.0.2.10");
        clock.Advance(TimeSpan.FromHours(1));
        known.Remember("192.0.2.10"); // a later session, an hour after the first
        Assert.True(known.IsEstablished("192.0.2.10"));
        CollectingLoggerFactory.LogEntry established = Assert.Single(logs.Entries, e => e.EventId == 3136);
        Assert.Equal(LogLevel.Trace, established.Level);
        Assert.Contains("192.0.2.10", established.Message, StringComparison.Ordinal);
        Assert.EndsWith("(1 of at most 3072 addresses established)", established.Message, StringComparison.Ordinal);

        // 10,000 new addresses, each in two sessions within the hour, fill the list again and again.
        for (int i = 0; i < 10_000; i++)
        {
            string address = Flood(i);
            known.Remember(address);
            clock.Advance(TimeSpan.FromMilliseconds(100));
            known.Remember(address);
        }

        Assert.True(known.IsKnown("192.0.2.10"));
        Assert.True(known.IsEstablished("192.0.2.10"));
        Assert.Equal(KnownClientAddresses.DefaultCapacity, known.Count);
        Assert.Equal(1, known.EstablishedCount);
        Assert.False(known.IsKnown(Flood(0))); // the recent addresses made room for each other
        Assert.True(known.IsKnown(Flood(9_999)));

        CollectingLoggerFactory.LogEntry dropped = logs.Entries.First(e => e.EventId == 3137);
        Assert.Equal(LogLevel.Debug, dropped.Level);
        Assert.StartsWith("KMIP client address 2001:db8:0::/64, last used ", dropped.Message, StringComparison.Ordinal);
        Assert.EndsWith("dropped from the full known list to make room for 2001:db8:fff::/64; established addresses are kept", dropped.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 3137 && e.Message.Contains("192.0.2.10", StringComparison.Ordinal));
        Assert.Equal(10_000 - (KnownClientAddresses.DefaultCapacity - 1), logs.Entries.Count(e => e.EventId == 3137));
    }

    [Fact]
    public void An_address_seen_again_within_the_hour_stays_recent()
    {
        KnownClientAddresses known = New(4);
        known.Remember("192.0.2.1");
        clock.Advance(TimeSpan.FromMinutes(59));
        known.Remember("192.0.2.1");
        Assert.True(known.IsKnown("192.0.2.1"));
        Assert.False(known.IsEstablished("192.0.2.1"));
        CollectingLoggerFactory.LogEntry added = Assert.Single(logs.Entries, e => e.EventId == 3128);
        Assert.Contains("192.0.2.1", added.Message, StringComparison.Ordinal);

        // Recent addresses make room for new ones, the one used longest ago first.
        known.Remember("192.0.2.2");
        known.Remember("192.0.2.3");
        known.Remember("192.0.2.4");
        clock.Advance(TimeSpan.FromMinutes(1));
        known.Remember("192.0.2.1"); // used again: now the newest
        known.Remember("192.0.2.5");
        Assert.False(known.IsKnown("192.0.2.2"));
        Assert.True(known.IsKnown("192.0.2.1"));
        Assert.True(known.IsEstablished("192.0.2.1")); // the last session was an hour after the first
        Assert.Contains(logs.Entries, e => e.EventId == 3137 && e.Message.StartsWith("KMIP client address 192.0.2.2, last used 1 minutes ago,", StringComparison.Ordinal));
    }

    [Fact]
    public void At_most_three_quarters_of_the_list_are_established()
    {
        KnownClientAddresses known = New(4);
        foreach (string address in Addresses(1, 4))
        {
            known.Remember(address);
        }

        clock.Advance(TimeSpan.FromHours(1));
        foreach (string address in Addresses(1, 4))
        {
            known.Remember(address);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        // The fourth took the place of the one used longest ago, which stays known as a recent address.
        Assert.Equal(3, known.EstablishedCount);
        Assert.False(known.IsEstablished("192.0.2.1"));
        Assert.True(known.IsKnown("192.0.2.1"));
        CollectingLoggerFactory.LogEntry demoted = Assert.Single(logs.Entries, e => e.EventId == 3138);
        Assert.Equal(LogLevel.Trace, demoted.Level);
        Assert.StartsWith("KMIP client address 192.0.2.1 is no longer established: the 3 places", demoted.Message, StringComparison.Ordinal);

        // So a new address always finds a recent one to replace, never an established one.
        known.Remember("192.0.2.9");
        Assert.False(known.IsKnown("192.0.2.1"));
        Assert.All(Addresses(2, 3), a => Assert.True(known.IsEstablished(a)));
    }

    [Fact]
    public void An_address_unused_for_a_day_is_no_longer_known_and_starts_again()
    {
        KnownClientAddresses known = New(4);
        known.Remember("192.0.2.1");
        clock.Advance(TimeSpan.FromHours(1));
        known.Remember("192.0.2.1");
        Assert.True(known.IsEstablished("192.0.2.1"));

        clock.Advance(TimeSpan.FromHours(24));
        Assert.False(known.IsKnown("192.0.2.1"));

        // An expired established address makes room like a recent one.
        foreach (string address in Addresses(2, 4))
        {
            known.Remember(address);
        }

        Assert.False(known.IsKnown("192.0.2.1"));
        Assert.Equal(0, known.EstablishedCount);
        Assert.Equal(4, known.Count);

        // Seen again after a day, an address starts as a new one.
        known.Remember("192.0.2.2");
        clock.Advance(TimeSpan.FromHours(25));
        known.Remember("192.0.2.2");
        Assert.True(known.IsKnown("192.0.2.2"));
        Assert.False(known.IsEstablished("192.0.2.2"));
    }

    [Fact]
    public void Clear_forgets_every_address()
    {
        KnownClientAddresses known = New(4);
        known.Remember("192.0.2.1");
        clock.Advance(TimeSpan.FromHours(1));
        known.Remember("192.0.2.1");
        known.Remember("192.0.2.2");
        Assert.Equal(2, known.Clear());
        Assert.Equal(0, known.Count);
        Assert.Equal(0, known.EstablishedCount);
        Assert.False(known.IsKnown("192.0.2.1"));
    }

    private static string Flood(int i) => "2001:db8:" + i.ToString("x", CultureInfo.InvariantCulture) + "::/64";

    private static IEnumerable<string> Addresses(int first, int count)
        => Enumerable.Range(first, count).Select(i => "192.0.2." + i.ToString(CultureInfo.InvariantCulture));

    private KnownClientAddresses New(int capacity) => new(capacity, clock, logs.CreateLogger("test"));

    /// <summary>A clock that moves only when told to.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private long ticks = TimeSpan.TicksPerDay;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref ticks);

        public void Advance(TimeSpan by) => Interlocked.Add(ref ticks, by.Ticks);
    }
}
