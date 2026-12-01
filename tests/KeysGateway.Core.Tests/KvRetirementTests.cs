using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>Material retirement of destroyed KV versions follows the destroy policy and is retried by the reconciler.</summary>
public sealed class KvRetirementTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Grace_policy_tags_at_once_and_requests_deletion_after_the_grace_period()
    {
        using Env env = new(DestroyPolicy.Grace(30));
        await env.Kv.WriteAsync(env.Admin, env.Mount, "g", Json("a"), null, Ct);
        await env.Kv.DestroyAsync(env.Admin, env.Mount, "g", [1], Ct);

        MaterialRecordInfo record = Assert.Single(await env.RecordsAsync());
        Assert.True(record.IsDestroyed);
        Assert.False(record.IsPendingDeletion);

        env.Fixture.Clock.Advance(TimeSpan.FromDays(29));
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.False(Assert.Single(await env.RecordsAsync()).IsPendingDeletion);

        env.Fixture.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(1, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.True(Assert.Single(await env.RecordsAsync()).IsPendingDeletion);

        // Idempotent.
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
    }

    [Fact]
    public async Task Immediate_and_purge_policies_hand_the_material_over_at_once()
    {
        using Env immediate = new(DestroyPolicy.Immediate);
        await immediate.Kv.WriteAsync(immediate.Admin, immediate.Mount, "i", Json("a"), null, Ct);
        await immediate.Kv.WriteAsync(immediate.Admin, immediate.Mount, "i", Json("b"), null, Ct);
        await immediate.Kv.DeleteMetadataAsync(immediate.Admin, immediate.Mount, "i", Ct);
        List<MaterialRecordInfo> records = await immediate.RecordsAsync();
        Assert.Equal(2, records.Count);
        Assert.All(records, r => Assert.True(r.IsDestroyed && r.IsPendingDeletion));
        Assert.Equal(0, await immediate.Kv.RetireDestroyedMaterialAsync(immediate.Fixture.Namespace, Ct));

        using Env purge = new(DestroyPolicy.Purge);
        await purge.Kv.WriteAsync(purge.Admin, purge.Mount, "p", Json("a"), null, Ct);
        await purge.Kv.DestroyAsync(purge.Admin, purge.Mount, "p", [1], Ct);
        Assert.Empty(await purge.RecordsAsync());
    }

    [Fact]
    public async Task Retirement_is_retried_when_the_backend_was_unavailable()
    {
        LifecycleTests.FlakyMaterialStore flaky = new();
        using Env env = new(DestroyPolicy.Immediate, flaky);
        await env.Kv.WriteAsync(env.Admin, env.Mount, "f", Json("a"), null, Ct);
        await env.Kv.WriteAsync(env.Admin, env.Mount, "f", Json("b"), null, Ct);

        flaky.Fail = true;
        await env.Kv.DestroyAsync(env.Admin, env.Mount, "f", [1], Ct);
        using (KvReadResult? r = await env.Kv.ReadAsync(env.Admin, env.Mount, "f", 1, Ct))
        {
            Assert.True(r!.Version.Destroyed); // refused at once, whatever the backend did
            Assert.Null(r.Data);
        }

        Assert.All(await env.RecordsAsync(), r => Assert.False(r.IsDestroyed));
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));

        flaky.Fail = false;
        Assert.Equal(1, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        List<MaterialRecordInfo> records = await env.RecordsAsync();
        Assert.Single(records, r => r.IsDestroyed && r.IsPendingDeletion);
        Assert.Single(records, r => !r.IsDestroyed && !r.IsPendingDeletion); // version 2 is untouched
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));

        using KvReadResult? live = await env.Kv.ReadAsync(env.Admin, env.Mount, "f", 2, Ct);
        Assert.NotNull(live!.Data);
    }

    private static byte[] Json(string value) => Encoding.UTF8.GetBytes("{\"value\":\"" + value + "\"}");

    private sealed class Env : IDisposable
    {
        private readonly IMaterialStore store;

        public Env(DestroyPolicy policy, IMaterialStore? material = null)
        {
            Fixture = new ServiceFixture(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = policy }, material: material);
            store = material ?? Fixture.Material;
            Kv = new KvService(Fixture.Registry, Fixture.Clock, NullLogger<KvService>.Instance);
            Mount = new KvMount("secret", Fixture.Namespace, KvWritePolicy.Versioned);
            Admin = Fixture.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy };
        }

        public ServiceFixture Fixture { get; }

        public KvService Kv { get; }

        public KvMount Mount { get; }

        public GatewayPrincipal Admin { get; }

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> list = [];
            await foreach (MaterialRecordInfo info in store.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                list.Add(info);
            }

            return list;
        }

        public void Dispose()
        {
            Kv.Dispose();
            Fixture.Dispose();
        }
    }
}
