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
}
