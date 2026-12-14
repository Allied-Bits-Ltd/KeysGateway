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

    [Fact]
    public async Task Trimmed_versions_follow_the_destroy_policy_even_without_destroy_rights()
    {
        // A writer without Destroy, in a namespace without AllowDestroy, must not purge old versions at once.
        using Env env = new(DestroyPolicy.Grace(30), allowDestroy: false, maxVersions: 1);
        GatewayPrincipal writer = env.Admin with { Permissions = GatewayPermissions.DatabaseClient };
        await env.Kv.WriteAsync(writer, env.Mount, "t", Json("a"), null, Ct);
        await env.Kv.WriteAsync(writer, env.Mount, "t", Json("b"), null, Ct);

        KvSecretMetadata? meta = await env.Kv.GetMetadataAsync(env.Admin, env.Mount, "t", Ct);
        Assert.Equal([2], meta!.Versions.Select(v => v.Version));
        Assert.Null(await env.Kv.ReadAsync(env.Admin, env.Mount, "t", 1, Ct));

        List<MaterialRecordInfo> records = await env.RecordsAsync();
        Assert.Equal(2, records.Count); // the trimmed material is kept for the grace period
        Assert.Single(records, r => r.IsDestroyed && !r.IsPendingDeletion);
        Assert.Single(records, r => !r.IsDestroyed);

        env.Fixture.Clock.Advance(TimeSpan.FromDays(29));
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        env.Fixture.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(1, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.Single(await env.RecordsAsync(), r => r.IsDestroyed && r.IsPendingDeletion);
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));

        // Once handed over, the trimmed version leaves the container; later trims add to it again.
        await env.Kv.WriteAsync(writer, env.Mount, "t", Json("c"), null, Ct);
        Assert.Equal(2, (await env.RecordsAsync()).Count(r => r.IsDestroyed));
        using KvReadResult? live = await env.Kv.ReadAsync(env.Admin, env.Mount, "t", 3, Ct);
        Assert.NotNull(live!.Data);
    }

    [Fact]
    public async Task Trimmed_versions_in_their_grace_period_are_bounded()
    {
        using Env env = new(DestroyPolicy.Grace(30), allowDestroy: false, maxVersions: 1);
        for (int i = 0; i < KvService.MaxTrimmedPending + 6; i++)
        {
            await env.Kv.WriteAsync(env.Admin, env.Mount, "b", Json("v" + i), null, Ct);
        }

        // 105 trimmed: the 5 oldest beyond the bound are handed to the backend (with its recovery window) at once.
        List<MaterialRecordInfo> records = await env.RecordsAsync();
        Assert.Equal(5, records.Count(r => r.IsDestroyed && r.IsPendingDeletion));
        Assert.Equal(KvService.MaxTrimmedPending, records.Count(r => r.IsDestroyed && !r.IsPendingDeletion));
        Assert.Single(records, r => !r.IsDestroyed);
    }

    [Fact]
    public async Task Trimmed_versions_are_purged_only_under_the_purge_policy()
    {
        using Env purge = new(DestroyPolicy.Purge, allowDestroy: false, maxVersions: 1);
        await purge.Kv.WriteAsync(purge.Admin, purge.Mount, "p", Json("a"), null, Ct);
        await purge.Kv.WriteAsync(purge.Admin, purge.Mount, "p", Json("b"), null, Ct);
        Assert.False(Assert.Single(await purge.RecordsAsync()).IsDestroyed);

        using Env immediate = new(DestroyPolicy.Immediate, allowDestroy: false, maxVersions: 1);
        await immediate.Kv.WriteAsync(immediate.Admin, immediate.Mount, "i", Json("a"), null, Ct);
        await immediate.Kv.WriteAsync(immediate.Admin, immediate.Mount, "i", Json("b"), null, Ct);
        List<MaterialRecordInfo> records = await immediate.RecordsAsync();
        Assert.Equal(2, records.Count); // deletion with the backend's recovery window, not a purge
        Assert.Single(records, r => r.IsDestroyed && r.IsPendingDeletion);
    }

    [Fact]
    public async Task Retirement_of_trimmed_versions_is_retried_when_the_backend_was_unavailable()
    {
        LifecycleTests.FlakyMaterialStore flaky = new();
        using Env env = new(DestroyPolicy.Immediate, flaky, allowDestroy: false, maxVersions: 1);
        await env.Kv.WriteAsync(env.Admin, env.Mount, "f", Json("a"), null, Ct);
        flaky.Fail = true;
        await env.Kv.WriteAsync(env.Admin, env.Mount, "f", Json("b"), null, Ct);
        Assert.Null(await env.Kv.ReadAsync(env.Admin, env.Mount, "f", 1, Ct));
        Assert.DoesNotContain(await env.RecordsAsync(), r => r.IsPendingDeletion);

        flaky.Fail = false;
        Assert.Equal(1, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.Single(await env.RecordsAsync(), r => r.IsDestroyed && r.IsPendingDeletion);
        Assert.Equal(0, await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
    }

    private static byte[] Json(string value) => Encoding.UTF8.GetBytes("{\"value\":\"" + value + "\"}");

    private sealed class Env : IDisposable
    {
        private readonly IMaterialStore store;

        public Env(DestroyPolicy policy, IMaterialStore? material = null, bool allowDestroy = true, int maxVersions = 0)
        {
            Fixture = new ServiceFixture(new NamespaceOptions { AllowDestroy = allowDestroy, DestroyPolicy = policy }, material: material);
            store = material ?? Fixture.Material;
            Kv = new KvService(Fixture.Registry, Fixture.Clock, NullLogger<KvService>.Instance);
            Mount = new KvMount("secret", Fixture.Namespace, KvWritePolicy.Versioned) { MaxVersions = maxVersions };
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
