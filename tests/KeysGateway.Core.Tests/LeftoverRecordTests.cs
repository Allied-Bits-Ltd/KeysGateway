using System.Runtime.CompilerServices;
using System.Text;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>
/// The material record that a Transit create or rotation, or a KV write, stores before its document write fails: it is
/// purged only when the failed write can no longer take effect, tagged as destroyed when the purge fails, and otherwise
/// left to the reconciler.
/// </summary>
public sealed class LeftoverRecordTests
{
    private const string Secret = "s3cr3t-value";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Transit_rotate_whose_commit_lands_after_the_check_keeps_a_decryptable_version()
    {
        // The document write reports an error, but the database applies it just after the check read the document. A
        // single read saw no reference and purged the record, and the latest version pointed at purged material.
        using Env env = new();
        await env.CreateKeyAsync("orders");
        env.Metadata.DelayNextReplace(onNextRead: true);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));

        Assert.NotNull(env.Metadata.DelayedResult);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), "rotate", "version 2", ": referenced");
        Assert.DoesNotContain(env.Logs.Entries, e => e.EventId == 1532);
        Assert.Contains(env.Logs.Entries, e => e.EventId == 1609 && e.Level == LogLevel.Trace && e.Message.Contains("changed", StringComparison.Ordinal));
        Assert.Equal(2, (await env.Transit.ReadKeyAsync(env.TransitClient, env.Mount, "orders", Ct))!.LatestVersion);
        Assert.All(await env.RecordsAsync(), r => Assert.False(r.IsDestroyed || r.IsPendingDeletion));
        string ciphertext = await env.EncryptAsync("orders");
        Assert.StartsWith("vault:v2:", ciphertext, StringComparison.Ordinal);
        Assert.Equal("payload", await env.DecryptAsync("orders", ciphertext));
    }

    [Fact]
    public async Task Transit_create_whose_commit_lands_after_the_check_keeps_a_decryptable_key()
    {
        using Env env = new();
        await env.CreateKeyAsync("first"); // creates the root key
        env.Metadata.DelayNextInsert(onNextRead: true);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.CreateKeyAsync(env.TransitClient, env.Mount, "orders", new TransitKeySettings(), Ct));

        Assert.NotNull(env.Metadata.DelayedResult);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), "create", "version 1", ": referenced");
        Assert.DoesNotContain(env.Logs.Entries, e => e.EventId == 1532);
        Assert.Equal("payload", await env.DecryptAsync("orders", await env.EncryptAsync("orders")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Kv_write_whose_commit_lands_after_the_check_keeps_a_readable_version(bool existing)
    {
        using Env env = new();
        if (existing)
        {
            await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json("v1"), null, Ct);
            env.Metadata.DelayNextReplace(onNextRead: true);
        }
        else
        {
            await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/other", Json("v1"), null, Ct); // creates the root key
            env.Metadata.DelayNextInsert(onNextRead: true);
        }

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct));

        int version = existing ? 2 : 1;
        Assert.NotNull(env.Metadata.DelayedResult);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1608), $"version {version}", ": referenced");
        Assert.DoesNotContain(env.Logs.Entries, e => e.EventId == 1148);
        using KvReadResult? read = await env.Kv.ReadAsync(env.KvClient, env.KvMount, "app/db", null, Ct);
        Assert.Equal(version, read!.Version.Version);
        Assert.True(read.Data!.FixedTimeEquals(Json(Secret).Span));
        env.AssertNoSecretLogged();
    }

    [Fact]
    public async Task Transit_rotate_whose_commit_arrives_after_the_fence_fails_and_the_record_is_purged()
    {
        // The fence wrote the document back unchanged, so the delayed write's compare-and-swap fails when it arrives.
        using Env env = new();
        await env.CreateKeyAsync("orders");
        env.Metadata.DelayNextReplace(onNextRead: false);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), "version 2", ": unreferenced");
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1532), "write-failed");
        Assert.Contains(env.Logs.Entries, e => e.EventId == 1609 && e.Message.Contains("fenced", StringComparison.Ordinal));
        Assert.Single(await env.RecordsAsync());
        Assert.Null(await env.Metadata.LandAsync());
        Assert.Equal(1, (await env.Transit.ReadKeyAsync(env.TransitClient, env.Mount, "orders", Ct))!.LatestVersion);

        Assert.Equal(2, (await env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct)).LatestVersion);
        Assert.Equal("payload", await env.DecryptAsync("orders", await env.EncryptAsync("orders")));
    }

    [Fact]
    public async Task Transit_create_whose_document_is_still_missing_is_committed_by_the_fence()
    {
        // The fence inserts the document the failed write meant to insert: the key exists, and the delayed insert fails.
        using Env env = new();
        await env.CreateKeyAsync("first");
        env.Metadata.DelayNextInsert(onNextRead: false);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.CreateKeyAsync(env.TransitClient, env.Mount, "orders", new TransitKeySettings(), Ct));

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), "create", ": committed");
        Assert.Contains(env.Logs.Entries, e => e.EventId == 1609 && e.Message.Contains("inserted", StringComparison.Ordinal));
        Assert.Null(await env.Metadata.LandAsync());
        Assert.False(await env.Transit.CreateKeyAsync(env.TransitClient, env.Mount, "orders", new TransitKeySettings(), Ct));
        Assert.Equal("payload", await env.DecryptAsync("orders", await env.EncryptAsync("orders")));
    }

    [Fact]
    public async Task Kv_write_whose_commit_arrives_after_the_fence_fails_and_the_record_is_purged()
    {
        using Env env = new();
        await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json("v1"), null, Ct);
        env.Metadata.DelayNextReplace(onNextRead: false);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct));

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1608), "version 2", ": unreferenced");
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1148), "write-failed");
        Assert.Single(await env.RecordsAsync());
        Assert.Null(await env.Metadata.LandAsync());
        using (KvReadResult? read = await env.Kv.ReadAsync(env.KvClient, env.KvMount, "app/db", null, Ct))
        {
            Assert.Equal(1, read!.Version.Version);
        }

        Assert.Equal(2, (await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct)).Version);
        using KvReadResult? latest = await env.Kv.ReadAsync(env.KvClient, env.KvMount, "app/db", null, Ct);
        Assert.True(latest!.Data!.FixedTimeEquals(Json(Secret).Span));
        env.AssertNoSecretLogged();
    }

    [Fact]
    public async Task Transit_record_of_an_unknown_outcome_is_settled_by_the_reconciler()
    {
        // The store cannot be read after the failed write, so nobody knows whether it took effect: the record stays and is
        // left to the reconciler. Once the store works again, the reconciler fences the document and purges the record;
        // the delayed write then fails.
        using Env env = new();
        await env.CreateKeyAsync("orders");
        env.Metadata.DelayNextReplace(onNextRead: false);
        env.Metadata.OnFailure = () => env.Metadata.FailReads = true;

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));

        env.Metadata.FailReads = false;
        env.Metadata.OnFailure = null;
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), ": unknown");
        CollectingLoggerFactory.LogEntry queued = Assert.Single(env.Logs.Entries, e => e.EventId == 1612);
        Assert.Equal(LogLevel.Debug, queued.Level);
        AssertMentions(queued, "transit", "(unknown)", "1 records wait");
        Assert.Equal(2, (await env.RecordsAsync()).Count);

        await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1614), ": purged");
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1615), "1 material records", "1 settled");
        Assert.Single(await env.RecordsAsync());
        Assert.Null(await env.Metadata.LandAsync());
        Assert.Equal(1, (await env.Transit.ReadKeyAsync(env.TransitClient, env.Mount, "orders", Ct))!.LatestVersion);

        // Nothing is left for the next run.
        await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);
        Assert.Single(env.Logs.Entries, e => e.EventId == 1615);
    }

    [Fact]
    public async Task Transit_record_the_reconciler_finds_referenced_is_kept()
    {
        using Env env = new();
        await env.CreateKeyAsync("orders");
        env.Metadata.FailNextReplace(afterWrite: true);
        env.Metadata.OnFailure = () => env.Metadata.FailReads = true;

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));
        env.Metadata.FailReads = false;
        await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1614), ": referenced");
        Assert.Equal(2, (await env.RecordsAsync()).Count);
        Assert.Equal("payload", await env.DecryptAsync("orders", await env.EncryptAsync("orders")));
    }

    [Fact]
    public async Task Kv_first_write_of_an_unknown_outcome_is_closed_by_the_reconciler()
    {
        // The container is still missing when the reconciler looks: it inserts a closed generation, so that the delayed
        // insert can no longer take effect, and purges the record. A later write starts the next generation.
        using Env env = new();
        await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/other", Json("v1"), null, Ct); // creates the root key
        env.Metadata.DelayNextInsert(onNextRead: false);
        env.Metadata.OnFailure = () => env.Metadata.FailReads = true;

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct));
        env.Metadata.FailReads = false;
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1608), ": unknown");
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1612), "kv", "(unknown)");

        await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);

        Assert.Contains(env.Logs.Entries, e => e.EventId == 1609 && e.Message.Contains("inserted", StringComparison.Ordinal));
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1614), ": purged");
        Assert.Null(await env.Metadata.LandAsync());
        Assert.Null(await env.Kv.ReadAsync(env.KvClient, env.KvMount, "app/db", null, Ct));
        Assert.Equal(1, (await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct)).Version);
        using KvReadResult? read = await env.Kv.ReadAsync(env.KvClient, env.KvMount, "app/db", null, Ct);
        Assert.True(read!.Data!.FixedTimeEquals(Json(Secret).Span));
        Assert.Equal(["app/"], await env.Kv.ListAsync(env.KvClient, env.KvMount, string.Empty, Ct));
        env.AssertNoSecretLogged();
    }

    [Fact]
    public async Task Unreferenced_record_that_cannot_be_purged_is_tagged_as_destroyed_and_skipped_by_a_rebuild()
    {
        // The document write failed without taking effect, and the purge of the new record fails too. The record used to
        // stay untagged, and a metadata rebuild could restore it in place of the version a retry committed.
        SwitchableMaterialStore material = new(new InMemoryMaterialStore()) { FailDeletion = true };
        using Env env = new(material);
        await env.CreateKeyAsync("orders");
        env.Metadata.FailNextReplace();

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1606), ": unreferenced");
        Assert.Single(env.Logs.Entries, e => e.EventId == 1513);
        CollectingLoggerFactory.LogEntry tagged = Assert.Single(env.Logs.Entries, e => e.EventId == 1610);
        Assert.Equal(LogLevel.Debug, tagged.Level);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1612), "(purge-failed)");
        MaterialRecordInfo leftover = Assert.Single(await env.RecordsAsync(), r => r.IsDestroyed);
        Assert.Contains(leftover.Id.Value, tagged.Message, StringComparison.Ordinal);

        Assert.Equal(2, (await env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct)).LatestVersion);
        string ciphertext = await env.EncryptAsync("orders");

        GatewayNamespace target = env.Namespace with { Metadata = new InMemoryMetadataStore() };
        RebuildReport report = await new MetadataRebuilder(env.Fixture.Clock, NullLogger.Instance) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);
        Assert.Contains(leftover.Id.Value, report.SkippedDestroyed);
        Assert.Empty(report.Conflicts);
        Assert.Equal([1, 2], Assert.Single(report.TransitKeys).Versions);
        using (TransitService rebuilt = new(new NamespaceRegistry([target]), env.Fixture.Clock, NullLogger<TransitService>.Instance))
        {
            TransitItemResult decrypted = Assert.Single(await rebuilt.DecryptAsync(env.TransitClient, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct));
            using (decrypted.Plaintext)
            {
                Assert.Equal("payload", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
            }
        }

        // Once deletion works again, the reconciler purges the record.
        material.FailDeletion = false;
        await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1614), ": purged");
        Assert.DoesNotContain(await env.RecordsAsync(), r => r.Id == leftover.Id);
    }

    [Fact]
    public async Task Kv_record_that_can_be_neither_purged_nor_tagged_is_retried_by_the_reconciler()
    {
        SwitchableMaterialStore material = new(new InMemoryMaterialStore()) { FailDeletion = true, FailTagging = true };
        using Env env = new(material);
        await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json("v1"), null, Ct);
        env.Metadata.FailNextReplace();

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct));

        Assert.Single(env.Logs.Entries, e => e.EventId == 1104);
        CollectingLoggerFactory.LogEntry failed = Assert.Single(env.Logs.Entries, e => e.EventId == 1611);
        Assert.Equal(LogLevel.Warning, failed.Level);
        AssertMentions(failed, "kv", nameof(StorageUnavailableException));
        Assert.Equal(2, (await env.RecordsAsync()).Count);
        Assert.DoesNotContain(await env.RecordsAsync(), r => r.IsDestroyed);

        // Still failing: the record is kept for the next run.
        await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);
        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1614), ": kept");

        material.FailDeletion = false;
        material.FailTagging = false;
        await env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);
        Assert.Contains(env.Logs.Entries, e => e.EventId == 1614 && e.Message.EndsWith(": purged", StringComparison.Ordinal));
        Assert.Single(await env.RecordsAsync());
        env.AssertNoSecretLogged();
    }

    [Fact]
    public async Task Records_beyond_the_capacity_are_not_tracked_and_are_reported()
    {
        SwitchableMaterialStore material = new(new InMemoryMaterialStore()) { FailDeletion = true };
        using Env env = new(material, leftoverCapacity: 1);
        await env.CreateKeyAsync("orders");
        for (int i = 0; i < 2; i++)
        {
            env.Metadata.FailNextReplace();
            await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct));
        }

        Assert.Single(env.Logs.Entries, e => e.EventId == 1612);
        CollectingLoggerFactory.LogEntry full = Assert.Single(env.Logs.Entries, e => e.EventId == 1613);
        Assert.Equal(LogLevel.Warning, full.Level);
        AssertMentions(full, "transit", "1 material records already wait");
        Assert.Equal(2, (await env.RecordsAsync()).Count(r => r.IsDestroyed)); // both tagged all the same
    }

    [Theory]
    [InlineData("transit")]
    [InlineData("kv")]
    public async Task Records_not_yet_checked_when_an_unexpected_error_stops_the_reconciler_wait_for_the_next_run(string engine)
    {
        // The run takes the records out of the queue first. An error that nobody expected used to drop the records
        // after the failing one, and nothing would ever purge them.
        SwitchableMaterialStore material = new(new InMemoryMaterialStore()) { FailDeletion = true };
        using Env env = new(material);
        if (engine == "transit")
        {
            await env.CreateKeyAsync("orders");
        }
        else
        {
            await env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json("v1"), null, Ct);
        }

        for (int i = 0; i < 3; i++)
        {
            env.Metadata.FailNextReplace();
            await Assert.ThrowsAsync<StorageUnavailableException>(() => engine == "transit"
                ? env.Transit.RotateKeyAsync(env.TransitClient, env.Mount, "orders", Ct)
                : env.Kv.WriteAsync(env.KvClient, env.KvMount, "app/db", Json(Secret), null, Ct));
        }

        Assert.Equal(3, env.Logs.Entries.Count(e => e.EventId == 1612));
        Assert.Equal(3, (await env.RecordsAsync()).Count(r => r.IsDestroyed));
        material.FailDeletion = false;
        material.UnexpectedDeletionFailureAfter = 1; // the first purge works, the second throws

        await Assert.ThrowsAsync<InvalidOperationException>(() => Retire());

        Assert.Single(env.Logs.Entries, e => e.EventId == 1614 && e.Message.EndsWith(": purged", StringComparison.Ordinal));
        Assert.Equal(2, env.Logs.Entries.Count(e => e.EventId == 1614 && e.Message.EndsWith(": kept", StringComparison.Ordinal)));
        Assert.DoesNotContain(env.Logs.Entries, e => e.EventId == 1615);
        Assert.Equal(2, (await env.RecordsAsync()).Count(r => r.IsDestroyed));

        await Retire();

        AssertMentions(Assert.Single(env.Logs.Entries, e => e.EventId == 1615), "2 material records", "2 settled");
        Assert.DoesNotContain(await env.RecordsAsync(), r => r.IsDestroyed);
        env.AssertNoSecretLogged();

        Task<int> Retire() => engine == "transit"
            ? env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct)
            : env.Kv.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct);
    }

    private static ReadOnlyMemory<byte> Json(string value) => Encoding.UTF8.GetBytes("{\"v\":\"" + value + "\"}");

    private static void AssertMentions(CollectingLoggerFactory.LogEntry entry, params string[] parts)
        => Assert.All(parts, part => Assert.Contains(part, entry.Message, StringComparison.Ordinal));

    private sealed class Env : IDisposable
    {
        public Env(IMaterialStore? material = null, int? leftoverCapacity = null)
        {
            Metadata = new FailingMetadataStore(new InMemoryMetadataStore());
            Fixture = new ServiceFixture(metadata: Metadata, material: material);
            Transit = new TransitService(Fixture.Registry, Fixture.Clock, Logs.CreateLogger<TransitService>())
            {
                LeftoverCapacity = leftoverCapacity ?? LeftoverQueue.DefaultCapacity,
            };
            Kv = new KvService(Fixture.Registry, Fixture.Clock, Logs.CreateLogger<KvService>());
            KvMount = new KvMount("secret", Fixture.Namespace, KvWritePolicy.Versioned);
            KvClient = Fixture.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle };
            TransitClient = Fixture.Client with
            {
                Permissions = GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle,
            };
        }

        public CollectingLoggerFactory Logs { get; } = new();

        public FailingMetadataStore Metadata { get; }

        public ServiceFixture Fixture { get; }

        public TransitService Transit { get; }

        public KvService Kv { get; }

        public KvMount KvMount { get; }

        public TransitMount Mount => Fixture.TransitMount;

        public GatewayPrincipal KvClient { get; }

        public GatewayPrincipal TransitClient { get; }

        public GatewayNamespace Namespace => Fixture.Registry.GetNamespace(Fixture.Namespace);

        public Task<bool> CreateKeyAsync(string name) => Transit.CreateKeyAsync(TransitClient, Mount, name, new TransitKeySettings(), Ct);

        public async Task<string> EncryptAsync(string name)
        {
            using KeyMaterial plaintext = KeyMaterial.CopyFrom(Encoding.UTF8.GetBytes("payload"));
            TransitItemResult encrypted = Assert.Single(await Transit.EncryptAsync(TransitClient, Mount, name, [new TransitItem { Plaintext = plaintext }], null, Ct));
            return encrypted.Ciphertext!;
        }

        public async Task<string> DecryptAsync(string name, string ciphertext)
        {
            TransitItemResult decrypted = Assert.Single(await Transit.DecryptAsync(TransitClient, Mount, name, [new TransitItem { Ciphertext = ciphertext }], Ct));
            using (decrypted.Plaintext)
            {
                return Encoding.UTF8.GetString(decrypted.Plaintext!.Span);
            }
        }

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> records = [];
            await foreach (MaterialRecordInfo info in Namespace.Material.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                records.Add(info);
            }

            return records;
        }

        public void AssertNoSecretLogged()
        {
            byte[] secret = Encoding.UTF8.GetBytes(Secret);
            foreach (CollectingLoggerFactory.LogEntry entry in Logs.Entries)
            {
                Assert.DoesNotContain(Secret, entry.Text, StringComparison.Ordinal);
                Assert.DoesNotContain(Convert.ToBase64String(secret), entry.Text, StringComparison.Ordinal);
                Assert.DoesNotContain(Convert.ToHexString(secret), entry.Text, StringComparison.OrdinalIgnoreCase);
            }
        }

        public void Dispose()
        {
            Transit.Dispose();
            Kv.Dispose();
            Fixture.Dispose();
            Logs.Dispose();
        }
    }

    // A material store whose deletion and destroyed tagging can be made to fail, as when the backend is unavailable.
    private sealed class SwitchableMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public bool FailDeletion { get; set; }

        public bool FailTagging { get; set; }

        // After this many more deletions, the next one throws an error that the services do not expect (once).
        public int? UnexpectedDeletionFailureAfter { get; set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
        {
            if (FailDeletion)
            {
                throw new StorageUnavailableException("deletion failed in the test store");
            }

            if (UnexpectedDeletionFailureAfter is int after)
            {
                if (after == 0)
                {
                    UnexpectedDeletionFailureAfter = null;
                    throw new InvalidOperationException("unexpected failure in the test store");
                }

                UnexpectedDeletionFailureAfter = after - 1;
            }

            return inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);
        }

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => FailTagging ? throw new StorageUnavailableException("tagging failed in the test store") : inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await foreach (MaterialRecordInfo info in inner.ListAsync(partition, cancellationToken))
            {
                yield return info;
            }
        }
    }
}
