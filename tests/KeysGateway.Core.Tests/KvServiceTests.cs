using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

public sealed class KvServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Write_once_mount_stores_and_returns_identical_data_and_refuses_overwrite()
    {
        using Env env = new(KvWritePolicy.WriteOnce);
        byte[] body = Encoding.UTF8.GetBytes("{\"key\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"}");
        KvVersionMetadata v1 = await env.Kv.WriteAsync(env.Client, env.Mount, "pg-key-1", body, null, Ct);
        Assert.Equal(1, v1.Version);

        using (KvReadResult? read = await env.Kv.ReadAsync(env.Client, env.Mount, "pg-key-1", null, Ct))
        {
            Assert.NotNull(read);
            Assert.True(read.Data!.FixedTimeEquals(body));
        }

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Kv.WriteAsync(env.Client, env.Mount, "pg-key-1", body, null, Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Contains("check-and-set", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_secret_reads_as_null()
    {
        using Env env = new(KvWritePolicy.WriteOnce);
        Assert.Null(await env.Kv.ReadAsync(env.Client, env.Mount, "nope", null, Ct));
        Assert.Null(await env.Kv.GetMetadataAsync(env.Client, env.Mount, "nope", Ct));
    }

    [Fact]
    public async Task Versioned_mount_keeps_versions_and_honours_cas()
    {
        using Env env = new(KvWritePolicy.Versioned);
        await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("v1"), 0, Ct);
        await Assert.ThrowsAsync<GatewayException>(() => env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("x"), 0, Ct));
        await Assert.ThrowsAsync<GatewayException>(() => env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("x"), 5, Ct));
        await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("v2"), 1, Ct);
        await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("v3"), null, Ct);

        using KvReadResult? v1 = await env.Kv.ReadAsync(env.Client, env.Mount, "app/db", 1, Ct);
        using KvReadResult? latest = await env.Kv.ReadAsync(env.Client, env.Mount, "app/db", null, Ct);
        Assert.True(v1!.Data!.FixedTimeEquals(Json("v1")));
        Assert.Equal(3, latest!.Version.Version);
        Assert.Null(await env.Kv.ReadAsync(env.Client, env.Mount, "app/db", 9, Ct));
    }

    [Fact]
    public async Task Concurrent_writers_produce_consecutive_versions_without_loss()
    {
        using Env env = new(KvWritePolicy.Versioned, maxVersions: 100);
        await Task.WhenAll(Enumerable.Range(0, 30).Select(i => Task.Run(() => env.Kv.WriteAsync(env.Client, env.Mount, "c", Json("w" + i), null, Ct), Ct)));
        KvSecretMetadata? meta = await env.Kv.GetMetadataAsync(env.Client, env.Mount, "c", Ct);
        Assert.Equal(30, meta!.CurrentVersion);
        Assert.Equal(Enumerable.Range(1, 30), meta.Versions.Select(v => v.Version));
    }

    [Fact]
    public async Task Concurrent_cas_zero_writes_create_exactly_one_secret()
    {
        using Env env = new(KvWritePolicy.Versioned);
        int ok = 0;
        await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(
            async () =>
            {
                try
                {
                    await env.Kv.WriteAsync(env.Client, env.Mount, "once", Json("w" + i), 0, Ct);
                    Interlocked.Increment(ref ok);
                }
                catch (GatewayException)
                {
                    // expected for all but one writer
                }
            },
            Ct)));
        Assert.Equal(1, ok);
    }

    [Fact]
    public async Task Soft_delete_hides_data_undelete_restores_it()
    {
        using Env env = new(KvWritePolicy.Versioned);
        await env.Kv.WriteAsync(env.Client, env.Mount, "s", Json("a"), null, Ct);
        await env.Kv.SoftDeleteAsync(env.Client, env.Mount, "s", [], Ct);
        using (KvReadResult? deleted = await env.Kv.ReadAsync(env.Client, env.Mount, "s", null, Ct))
        {
            Assert.Null(deleted!.Data);
            Assert.NotNull(deleted.Version.DeletionTime);
        }

        await env.Kv.UndeleteAsync(env.Client, env.Mount, "s", [1], Ct);
        using KvReadResult? restored = await env.Kv.ReadAsync(env.Client, env.Mount, "s", null, Ct);
        Assert.True(restored!.Data!.FixedTimeEquals(Json("a")));
    }

    [Fact]
    public async Task Write_once_soft_deleted_secret_still_blocks_rewrite()
    {
        using Env env = new(KvWritePolicy.WriteOnce);
        await env.Kv.WriteAsync(env.Client, env.Mount, "k", Json("a"), null, Ct);
        await env.Kv.SoftDeleteAsync(env.Client, env.Mount, "k", [], Ct);
        await Assert.ThrowsAsync<GatewayException>(() => env.Kv.WriteAsync(env.Client, env.Mount, "k", Json("b"), null, Ct));
    }

    [Fact]
    public async Task Destroy_and_metadata_delete_need_permission_and_allow_destroy()
    {
        using Env env = new(KvWritePolicy.Versioned);
        await env.Kv.WriteAsync(env.Client, env.Mount, "d", Json("a"), null, Ct);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => env.Kv.DestroyAsync(env.Client, env.Mount, "d", [1], Ct))).Error);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => env.Kv.DestroyAsync(env.Client, env.Mount, "d", [1], Ct))).Error);
        GatewayPrincipal admin = env.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Destroy };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => env.Kv.DestroyAsync(admin, env.Mount, "d", [1], Ct))).Error);

        using Env allowing = new(KvWritePolicy.Versioned, allowDestroy: true);
        GatewayPrincipal admin2 = allowing.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Destroy };
        await allowing.Kv.WriteAsync(admin2, allowing.Mount, "d", Json("a"), null, Ct);
        await allowing.Kv.DestroyAsync(admin2, allowing.Mount, "d", [1], Ct);
        using (KvReadResult? r = await allowing.Kv.ReadAsync(admin2, allowing.Mount, "d", 1, Ct))
        {
            Assert.True(r!.Version.Destroyed);
            Assert.Null(r.Data);
        }

        await allowing.Kv.DeleteMetadataAsync(admin2, allowing.Mount, "d", Ct);
        Assert.Null(await allowing.Kv.GetMetadataAsync(admin2, allowing.Mount, "d", Ct));
        KvVersionMetadata fresh = await allowing.Kv.WriteAsync(admin2, allowing.Mount, "d", Json("new"), null, Ct);
        Assert.Equal(1, fresh.Version); // a new generation starts over
    }

    [Fact]
    public async Task List_returns_direct_children_and_folders()
    {
        using Env env = new(KvWritePolicy.Versioned);
        foreach (string p in new[] { "a", "b/c", "b/d/e", "z" })
        {
            await env.Kv.WriteAsync(env.Client, env.Mount, p, Json(p), null, Ct);
        }

        Assert.Equal(["a", "b/", "z"], await env.Kv.ListAsync(env.Client, env.Mount, string.Empty, Ct));
        Assert.Equal(["c", "d/"], await env.Kv.ListAsync(env.Client, env.Mount, "b", Ct));
        Assert.Empty(await env.Kv.ListAsync(env.Client, env.Mount, "nothing", Ct));
    }

    [Fact]
    public async Task Max_versions_trims_old_versions()
    {
        using Env env = new(KvWritePolicy.Versioned, maxVersions: 2);
        for (int i = 0; i < 4; i++)
        {
            await env.Kv.WriteAsync(env.Client, env.Mount, "t", Json("v" + i), null, Ct);
        }

        KvSecretMetadata? meta = await env.Kv.GetMetadataAsync(env.Client, env.Mount, "t", Ct);
        Assert.Equal([3, 4], meta!.Versions.Select(v => v.Version));
        Assert.Null(await env.Kv.ReadAsync(env.Client, env.Mount, "t", 1, Ct));
    }

    [Theory]
    [InlineData("../x")]
    [InlineData("a/./b")]
    [InlineData("a//b")]
    [InlineData("")]
    public async Task Invalid_paths_are_rejected(string path)
    {
        using Env env = new(KvWritePolicy.Versioned);
        await Assert.ThrowsAsync<GatewayException>(() => env.Kv.WriteAsync(env.Client, env.Mount, path, Json("x"), null, Ct));
    }

    [Fact]
    public async Task Mount_of_another_namespace_is_denied()
    {
        using Env env = new(KvWritePolicy.Versioned);
        KvMount foreign = env.Mount with { Namespace = NamespaceId.Parse("other") };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => env.Kv.ReadAsync(env.Client, foreign, "a", null, Ct))).Error);
    }

    private static byte[] Json(string value) => Encoding.UTF8.GetBytes("{\"value\":\"" + value + "\"}");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_failed_version_list_write_purges_its_record_unless_it_took_effect(bool tookEffect)
    {
        // The material record is stored before the version list. When the list's write fails without taking effect, the
        // record is referenced by nothing and is purged, so that a retry's record for the same version has no competitor;
        // when the write took effect (a timeout that hid it), the record is a committed version and is kept.
        using CollectingLoggerFactory logs = new();
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(KvWritePolicy.Versioned, metadata: metadata, logger: logs.CreateLogger<KvService>());
        await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("v1"), null, Ct);
        metadata.FailNextReplace(afterWrite: tookEffect);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("s3cr3t-v2"), null, Ct));

        CollectingLoggerFactory.LogEntry failed = Assert.Single(logs.Entries, e => e.EventId == 1608);
        Assert.Equal(LogLevel.Warning, failed.Level);
        Assert.Contains(nameof(StorageUnavailableException), failed.Message, StringComparison.Ordinal);
        Assert.Contains("version 2", failed.Message, StringComparison.Ordinal);
        Assert.Contains(tookEffect ? ": referenced" : ": unreferenced", failed.Message, StringComparison.Ordinal);
        Assert.Equal(tookEffect ? 2 : 1, (await env.RecordsAsync()).Count);
        Assert.Equal(tookEffect ? 0 : 1, logs.Entries.Count(e => e.EventId == 1148 && e.Message.Contains("write-failed", StringComparison.Ordinal)));

        // The retry writes version 2 (or 3, when the failed write took effect), and every version reads back.
        KvVersionMetadata retried = await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Json("s3cr3t-v2"), null, Ct);
        Assert.Equal(tookEffect ? 3 : 2, retried.Version);
        using KvReadResult? latest = await env.Kv.ReadAsync(env.Client, env.Mount, "app/db", null, Ct);
        Assert.True(latest!.Data!.FixedTimeEquals(Json("s3cr3t-v2")));
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains("s3cr3t", StringComparison.Ordinal));
    }

    private sealed class Env : IDisposable
    {
        private readonly ServiceFixture fixture;

        public Env(KvWritePolicy policy, int maxVersions = 0, bool allowDestroy = false, IMetadataStore? metadata = null, ILogger<KvService>? logger = null)
        {
            fixture = new ServiceFixture(new NamespaceOptions { AllowDestroy = allowDestroy }, metadata);
            Kv = new KvService(fixture.Registry, fixture.Clock, logger ?? NullLogger<KvService>.Instance);
            Mount = new KvMount("secret", fixture.Namespace, policy) { MaxVersions = maxVersions };
            Client = fixture.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle };
        }

        public KvService Kv { get; }

        public KvMount Mount { get; }

        public GatewayPrincipal Client { get; }

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> list = [];
            await foreach (MaterialRecordInfo info in fixture.Material.ListAsync(new MaterialPartition(fixture.Namespace), Ct))
            {
                list.Add(info);
            }

            return list;
        }

        public void Dispose()
        {
            Kv.Dispose();
            fixture.Dispose();
        }
    }
}
