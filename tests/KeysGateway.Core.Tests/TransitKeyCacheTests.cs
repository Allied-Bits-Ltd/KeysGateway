using KeysGateway.Core.Transit;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Tests;

/// <summary>The cache of unwrapped Transit key versions.</summary>
public sealed class TransitKeyCacheTests
{
    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");

    private static CollectingLoggerFactory.LogEntry[] Events(CollectingLoggerFactory logs, int id) =>
        [.. logs.For("test").Where(e => e.EventId == id)];

    [Fact]
    public void Put_then_TryGet_returns_a_copy_and_a_miss_returns_null()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(15), clock) { Logger = logs.CreateLogger("test") };
        Assert.True(cache.Enabled);
        Assert.Null(cache.TryGet(Ns, "r1"));
        Assert.Single(Events(logs, 1501));

        byte[] material = [1, 2, 3];
        cache.Put(Ns, "r1", material);
        material[0] = 99; // the cache holds its own copy
        using (KeyMaterial? hit = cache.TryGet(Ns, "r1"))
        {
            Assert.Equal([1, 2, 3], hit!.Span.ToArray());
        }

        Assert.Single(Events(logs, 1500));
        Assert.Single(Events(logs, 1503));
        Assert.Null(cache.TryGet(NamespaceId.Parse("pg-b"), "r1"));
    }

    [Fact]
    public void Entries_expire_after_the_ttl()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromSeconds(60), clock) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "r1", [1]);
        clock.Advance(TimeSpan.FromSeconds(59));
        using (KeyMaterial? hit = cache.TryGet(Ns, "r1"))
        {
            Assert.NotNull(hit);
        }

        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Null(cache.TryGet(Ns, "r1"));
        Assert.Equal(0, cache.Count);
        Assert.Single(Events(logs, 1502));
    }

    [Fact]
    public void The_oldest_entry_is_evicted_at_capacity()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(5), clock, capacity: 2) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "a", [1]);
        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(Ns, "b", [2]);
        cache.Put(Ns, "c", [3]);
        Assert.Null(cache.TryGet(Ns, "a"));
        Assert.Equal(2, cache.Count);
        Assert.NotNull(cache.TryGet(Ns, "b"));
        Assert.NotNull(cache.TryGet(Ns, "c"));

        CollectingLoggerFactory.LogEntry full = Assert.Single(Events(logs, 1504));
        Assert.Equal(LogLevel.Debug, full.Level);
        CollectingLoggerFactory.LogEntry evicted = Assert.Single(Events(logs, 1505));
        Assert.Contains("record a ", evicted.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Expired_entries_are_dropped_before_live_ones_at_capacity()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using TransitKeyCache cache = new(TimeSpan.FromSeconds(10), clock, capacity: 2);
        cache.Put(Ns, "a", [1]);
        clock.Advance(TimeSpan.FromSeconds(5));
        cache.Put(Ns, "b", [2]);
        clock.Advance(TimeSpan.FromSeconds(6)); // "a" has expired, "b" is live
        cache.Put(Ns, "c", [3]);
        Assert.NotNull(cache.TryGet(Ns, "b"));
        Assert.NotNull(cache.TryGet(Ns, "c"));
        Assert.Equal(2, cache.Count);
    }

    [Fact]
    public void Remove_drops_one_entry()
    {
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(5), TimeProvider.System) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "a", [1]);
        cache.Put(Ns, "b", [2]);
        cache.Remove(Ns, "a");
        cache.Remove(Ns, "missing");
        Assert.Null(cache.TryGet(Ns, "a"));
        Assert.NotNull(cache.TryGet(Ns, "b"));
        Assert.Equal(1, cache.Count);
        Assert.Single(Events(logs, 1506));
    }

    [Fact]
    public void A_ttl_of_zero_or_a_capacity_of_zero_disables_the_cache()
    {
        using TransitKeyCache noTtl = new(TimeSpan.Zero, TimeProvider.System);
        using TransitKeyCache noCapacity = new(TimeSpan.FromMinutes(1), TimeProvider.System, capacity: 0);
        foreach (TransitKeyCache cache in new[] { noTtl, noCapacity })
        {
            Assert.False(cache.Enabled);
            cache.Put(Ns, "a", [1]);
            Assert.Equal(0, cache.Count);
            Assert.Null(cache.TryGet(Ns, "a"));
        }
    }

    [Fact]
    public void The_constructor_rejects_out_of_range_settings()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TransitKeyCache(TimeSpan.FromHours(24) + TimeSpan.FromTicks(1), TimeProvider.System));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TransitKeyCache(TimeSpan.FromSeconds(-1), TimeProvider.System));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TransitKeyCache(TimeSpan.FromMinutes(1), TimeProvider.System, TransitKeyCache.MaxCapacity + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TransitKeyCache(TimeSpan.FromMinutes(1), TimeProvider.System, -1));
        using TransitKeyCache max = new(TransitKeyCache.MaxTtl, TimeProvider.System, TransitKeyCache.MaxCapacity);
        Assert.True(max.Enabled);
    }

    [Fact]
    public void A_returned_copy_stays_valid_after_eviction_and_dispose_clears_the_cache()
    {
        using CollectingLoggerFactory logs = new();
        TransitKeyCache cache = new(TimeSpan.FromMinutes(5), TimeProvider.System, capacity: 1) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "a", [7, 8, 9]);
        using KeyMaterial copy = cache.TryGet(Ns, "a")!;
        cache.Put(Ns, "b", [1]); // evicts and zeroes "a"
        Assert.Equal([7, 8, 9], copy.Span.ToArray());

        cache.Dispose();
        Assert.Equal(0, cache.Count);
        CollectingLoggerFactory.LogEntry cleared = Assert.Single(Events(logs, 1507));
        Assert.Contains("1 entries", cleared.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Log_entries_never_carry_material()
    {
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(5), TimeProvider.System) { Logger = logs.CreateLogger("test") };
        byte[] secret = [0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34];
        cache.Put(Ns, "r1", secret);
        cache.TryGet(Ns, "r1")?.Dispose();
        cache.Remove(Ns, "r1");
        string all = string.Join('\n', logs.Entries.Select(e => e.Message));
        Assert.DoesNotContain(Convert.ToBase64String(secret), all, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(secret), all, StringComparison.OrdinalIgnoreCase);
    }
}
