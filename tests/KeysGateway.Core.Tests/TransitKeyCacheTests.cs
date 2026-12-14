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
    public void Setting_the_wall_clock_back_does_not_extend_the_ttl()
    {
        // Expiry was measured on the wall clock: setting the system clock back an hour kept unwrapped key versions an hour
        // longer than the TTL.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch.AddDays(1));
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromSeconds(60), clock) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "r1", [1]);
        cache.Put(Ns, "r2", [2]);
        clock.SetWallClock(DateTimeOffset.UnixEpoch);
        clock.Advance(TimeSpan.FromSeconds(61));

        Assert.Null(cache.TryGet(Ns, "r1"));
        Assert.Equal(1, cache.Sweep());
        Assert.Equal(0, cache.Count);
        Assert.Single(Events(logs, 1502));
        Assert.Single(Events(logs, 1607));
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
    public void Expired_entries_are_zeroed_by_the_sweep_without_being_read_again()
    {
        // A key that was deleted or is no longer used stayed unwrapped in memory until the cache filled up.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using CollectingLoggerFactory logs = new();
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(15), clock) { Logger = logs.CreateLogger("test") };
        cache.Put(Ns, "r1", [1, 2, 3]);
        clock.Advance(TimeSpan.FromMinutes(5));
        cache.Put(Ns, "r2", [4, 5]);
        Assert.Equal(0, cache.Sweep());

        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(1, cache.Sweep()); // r1 expired, r2 lives 5 more minutes
        Assert.Equal(1, cache.Count);
        CollectingLoggerFactory.LogEntry swept = Assert.Single(Events(logs, 1607));
        Assert.Equal(LogLevel.Debug, swept.Level);
        Assert.Contains("1 expired entries", swept.Message, StringComparison.Ordinal);

        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(1, cache.Sweep());
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Unwrapped_keys_stay_in_memory_at_most_a_quarter_ttl_past_their_expiry()
    {
        TimerClock clock = new(DateTimeOffset.UnixEpoch);
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(15), clock);
        Assert.Equal(TimeSpan.FromSeconds(225), cache.SweepPeriod);
        Assert.Equal(cache.SweepPeriod, clock.Period);

        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(Ns, "r1", [1, 2, 3]); // expires at 901 s; the timer fires every 225 s
        TimeSpan elapsed = TimeSpan.FromSeconds(1);
        while (cache.Count > 0)
        {
            TimeSpan next = TimeSpan.FromTicks(((elapsed.Ticks / clock.Period.Ticks) + 1) * clock.Period.Ticks);
            clock.Advance(next - elapsed);
            elapsed = next;
            clock.Fire();
        }

        Assert.Equal(TimeSpan.FromSeconds(1125), elapsed); // the first sweep after 901 s
        Assert.True(elapsed <= TimeSpan.FromSeconds(1) + TimeSpan.FromMinutes(15) + cache.SweepPeriod);

        using TransitKeyCache shortLived = new(TimeSpan.FromMilliseconds(500), clock);
        Assert.Equal(TimeSpan.FromMilliseconds(250), shortLived.SweepPeriod); // never more often than every 250 ms

        TimerClock unused = new(DateTimeOffset.UnixEpoch);
        using TransitKeyCache off = new(TimeSpan.Zero, unused);
        Assert.Equal(TimeSpan.Zero, unused.Period); // a cache that is off has no timer
    }

    [Fact]
    public void A_refreshed_entry_moves_behind_the_others_for_eviction()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(5), clock, capacity: 2);
        cache.Put(Ns, "a", [1]);
        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(Ns, "b", [2]);
        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(Ns, "a", [3]); // stored again: now the newest
        cache.Put(Ns, "c", [4]);

        Assert.Null(cache.TryGet(Ns, "b"));
        using KeyMaterial? a = cache.TryGet(Ns, "a");
        Assert.Equal([3], a!.Span.ToArray());
        Assert.NotNull(cache.TryGet(Ns, "c"));
        Assert.Equal(2, cache.Count);
    }

    [Fact]
    public void Eviction_at_capacity_does_not_scan_the_entries()
    {
        // At capacity every Put scanned all entries under the lock: 100,000 Puts into a full cache of 50,000 entries took
        // billions of steps. Now each one removes the oldest entry directly.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        const int Capacity = 50_000;
        using TransitKeyCache cache = new(TimeSpan.FromMinutes(15), clock, Capacity);
        byte[] material = [1, 2, 3, 4];
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        for (int i = 0; i < 3 * Capacity; i++)
        {
            cache.Put(Ns, "r" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), material);
        }

        Assert.True(System.Diagnostics.Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(20));
        Assert.Equal(Capacity, cache.Count);
        Assert.Null(cache.TryGet(Ns, "r" + ((2 * Capacity) - 1).ToString(System.Globalization.CultureInfo.InvariantCulture)));
        Assert.NotNull(cache.TryGet(Ns, "r" + (2 * Capacity).ToString(System.Globalization.CultureInfo.InvariantCulture)));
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

    // A manual clock that remembers the last timer created on it, so that a test can fire it.
    private sealed class TimerClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset now = start;
        private long elapsed;
        private TimerCallback? callback;
        private object? state;

        public TimeSpan Period { get; private set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => now;

        public override long GetTimestamp() => elapsed;

        public void Advance(TimeSpan by)
        {
            now += by;
            elapsed += by.Ticks;
        }

        public void Fire() => callback?.Invoke(state);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            (this.callback, this.state, Period) = (callback, state, period);
            return new NoTimer();
        }

        private sealed class NoTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose()
            {
                // Nothing runs on its own.
            }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
