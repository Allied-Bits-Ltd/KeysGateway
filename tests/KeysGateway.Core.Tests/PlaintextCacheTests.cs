using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>The optional plaintext cache.</summary>
public sealed class PlaintextCacheTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Expired_entries_are_zeroed_by_the_sweep_without_being_read_again()
    {
        // An entry read once stayed in memory until it was read again or the cache filled.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Put(ns, "r1", [1, 2, 3]);
        cache.Put(ns, "r2", [4, 5]);
        Assert.Equal(0, cache.Sweep());
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(2, cache.Sweep());
        Assert.Equal(0, cache.Count);
        Assert.Equal(0, cache.Bytes);
    }

    [Fact]
    public void Setting_the_wall_clock_back_does_not_extend_the_ttl()
    {
        // Expiry was measured on the wall clock: setting the system clock back kept plaintext longer than the TTL.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch.AddDays(1));
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Put(ns, "r1", [1, 2, 3]);
        cache.Put(ns, "r2", [4, 5]);
        clock.SetWallClock(DateTimeOffset.UnixEpoch);
        clock.Advance(TimeSpan.FromSeconds(30));
        using (KeyMaterial? hit = cache.TryGet(ns, "r1"))
        {
            Assert.NotNull(hit);
        }

        clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Null(cache.TryGet(ns, "r1"));
        Assert.Equal(1, cache.Sweep());
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Plaintext_stays_in_memory_at_most_a_quarter_ttl_past_its_expiry()
    {
        // The sweep ran once per TTL, so an entry that expired just after a sweep stayed for
        // almost two TTLs.
        TimerClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock);
        Assert.Equal(TimeSpan.FromSeconds(15), cache.SweepPeriod);
        Assert.Equal(TimeSpan.FromSeconds(15), clock.Period);

        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(NamespaceId.Parse("pg-a"), "r1", [1, 2, 3]); // expires at 61 s
        // The timer fires at 15, 30, 45, 60 and 75 seconds.
        clock.Advance(clock.Period - TimeSpan.FromSeconds(1));
        clock.Fire();
        int sweeps = 1;
        while (cache.Count > 0)
        {
            clock.Advance(clock.Period);
            clock.Fire();
            sweeps++;
        }

        // Gone with the first sweep after 61 s (at 75 s), within the TTL plus a quarter of it.
        Assert.Equal(5, sweeps);
        Assert.True(clock.GetUtcNow() - DateTimeOffset.UnixEpoch <= TimeSpan.FromSeconds(1) + cache.Ttl + cache.SweepPeriod);

        using PlaintextCache shortLived = new(TimeSpan.FromMilliseconds(500), clock);
        Assert.Equal(TimeSpan.FromMilliseconds(250), shortLived.SweepPeriod); // never more often than every 250 ms
    }

    [Fact]
    public async Task The_sweep_runs_on_its_own()
    {
        using PlaintextCache cache = new(TimeSpan.FromSeconds(1), TimeProvider.System);
        cache.Put(NamespaceId.Parse("pg-a"), "r1", [1, 2, 3]);
        for (int i = 0; i < 100 && cache.Count > 0; i++)
        {
            await Task.Delay(50, Ct);
        }

        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void The_cache_is_bounded_in_bytes_and_skips_large_values()
    {
        // A bound by entries alone let 1 MiB secrets fill gigabytes.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock, capacity: 100, maxBytes: 1000);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Put(ns, "big", new byte[PlaintextCache.MaxEntryBytes + 1]);
        Assert.Equal(0, cache.Count);
        for (int i = 0; i < 5; i++)
        {
            cache.Put(ns, "r" + i, new byte[300]);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.True(cache.Bytes <= 1000);
        Assert.Equal(3, cache.Count);
        Assert.Null(cache.TryGet(ns, "r0")); // the oldest went first
    }

    [Fact]
    public void A_removed_record_is_not_cached_again_even_by_a_read_that_started_after_the_removal()
    {
        // A reader that checked the metadata before a destroy, but read the generation after
        // it, must still not put the destroyed record back.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Remove(ns, "destroyed");
        cache.Put(ns, "destroyed", [1, 2, 3], cache.Generation);
        Assert.Null(cache.TryGet(ns, "destroyed"));
    }

    [Fact]
    public void Sweeps_and_skipped_values_are_logged()
    {
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock) { Logger = logs.CreateLogger("cache") };
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Put(ns, "big", new byte[PlaintextCache.MaxEntryBytes + 1]);
        cache.Put(ns, "r1", [9, 9, 9]);
        clock.Advance(TimeSpan.FromSeconds(61));
        cache.Sweep();
        Assert.Single(logs.Entries, e => e is { EventId: 1349, Level: Microsoft.Extensions.Logging.LogLevel.Trace } && e.Message.Contains("big", StringComparison.Ordinal));
        Assert.Single(logs.Entries, e => e is { EventId: 1348, Level: Microsoft.Extensions.Logging.LogLevel.Debug } && e.Message.Contains('1'));
    }

    [Fact]
    public void A_read_that_overlaps_a_removal_is_not_cached()
    {
        // A read that started before a destroy must not put the destroyed material back.
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        long seen = cache.Generation;
        cache.Remove(ns, "r1"); // the destroy
        cache.Put(ns, "r1", [1, 2, 3], seen);
        Assert.Null(cache.TryGet(ns, "r1"));
        cache.Put(ns, "r2", [1, 2, 3], cache.Generation); // another record is cached as usual
        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public void The_ttl_is_bounded_and_entries_expire()
    {
        ServiceFixture.ManualClock clock = new(DateTimeOffset.UnixEpoch);
        Assert.Throws<ArgumentOutOfRangeException>(() => new PlaintextCache(TimeSpan.Zero, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PlaintextCache(TimeSpan.FromSeconds(301), clock));

        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), clock, capacity: 2);
        NamespaceId ns = NamespaceId.Parse("pg-a");
        cache.Put(ns, "r1", [1, 2, 3]);
        using (KeyMaterial? hit = cache.TryGet(ns, "r1"))
        {
            Assert.Equal([1, 2, 3], hit!.Span.ToArray());
        }

        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.Null(cache.TryGet(ns, "r1"));

        cache.Put(ns, "a", [1]);
        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Put(ns, "b", [2]);
        cache.Put(ns, "c", [3]); // over capacity: the oldest goes
        Assert.Null(cache.TryGet(ns, "a"));
        Assert.Equal(2, cache.Count);
    }

    [Fact]
    public async Task Cached_material_survives_a_kek_outage_but_never_outlives_the_metadata()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = new DestroyPolicy(DestroyMode.Immediate, 0, 7) });
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), f.Clock);
        using ManagedObjectService service = new(f.Registry, f.Clock, NullLogger<ManagedObjectService>.Instance, cache);
        GatewayPrincipal admin = new("admin", f.Namespace, GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy, "test");
        ManagedObject obj = await service.RegisterAsync(admin, ServiceFixture.AesKey("cached"), Ct);
        using (await service.GetAsync(admin, obj.Uid, Ct))
        {
            // the first read decrypts and fills the cache
        }

        Assert.Equal(1, cache.Count);

        // The KEK fails (its key is disposed): a cached read still works within the TTL.
        f.Protector.Dispose();
        using (ManagedObjectWithMaterial again = await service.GetAsync(admin, obj.Uid, Ct))
        {
            Assert.True(again.Material.Span.SequenceEqual(Enumerable.Repeat((byte)0x5A, 32).ToArray()));
        }

        // Metadata is still read fresh: after Destroy the cached copy is never returned, and it is zeroed at once.
        await service.ActivateAsync(admin, obj.Uid, Ct);
        await service.RevokeAsync(admin, obj.Uid, new RevocationRequest(false, 5, null, null), Ct);
        await service.DestroyAsync(admin, obj.Uid, Ct);
        Assert.Equal(0, cache.Count);
        GatewayException gone = await Assert.ThrowsAsync<GatewayException>(() => service.GetAsync(admin, obj.Uid, Ct));
        Assert.Equal(GatewayError.ObjectDestroyed, gone.Error);
    }

    [Fact]
    public async Task Kv_reads_use_the_cache_and_verify_it_against_the_metadata()
    {
        using ServiceFixture f = new();
        using PlaintextCache cache = new(TimeSpan.FromSeconds(60), f.Clock);
        using KvService kv = new(f.Registry, f.Clock, NullLogger<KvService>.Instance, cache);
        KvMount mount = new("tde", f.Namespace, KvWritePolicy.WriteOnce);
        await kv.WriteAsync(f.Client, mount, "k", new byte[] { 7, 7, 7 }, null, Ct);
        using (await kv.ReadAsync(f.Client, mount, "k", null, Ct))
        {
            // fills the cache
        }

        Assert.Equal(1, cache.Count);
        f.Protector.Dispose();
        using KvReadResult? cached = await kv.ReadAsync(f.Client, mount, "k", null, Ct);
        Assert.Equal([7, 7, 7], cached!.Data!.Span.ToArray());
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
