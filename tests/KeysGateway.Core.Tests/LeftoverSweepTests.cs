using System.Runtime.CompilerServices;
using System.Text;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>
/// A record that a failed KV write left, tagged as destroyed because its purge failed too, was tracked only in memory:
/// after a restart nothing found it, and <c>admin check</c> skipped destroyed records, so it stayed for ever. The check
/// reports it, and the reconciler's sweep hands it to the destroy policy.
/// </summary>
public sealed class LeftoverSweepTests
{
    private const string Secret = "leftover-s3cr3t-value";

    private static readonly TimeSpan MinimumAge = TimeSpan.FromHours(1);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_leftover_from_before_a_restart_is_reported_and_its_deletion_requested_by_the_sweep()
    {
        using Env env = new();
        MaterialRecordId leftover = await env.LeaveTaggedLeftoverAsync();

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct);
        ConsistencyFinding finding = Assert.Single(report.Findings, f => f.Code == LeftoverSweep.FindingCode);
        Assert.Equal(FindingSeverity.Warning, finding.Severity);
        Assert.Equal(leftover.Value, finding.Subject);
        Assert.DoesNotContain(report.Findings, f => f.Severity == FindingSeverity.Error);

        env.Material.FailDeletion = false;
        LeftoverSweepResult result = await LeftoverSweep.SweepAsync(env.Namespace, Later(), MinimumAge, env.Logs.CreateLogger("sweep"), Ct);

        Assert.Equal(new LeftoverSweepResult(1, Completed: true), result);
        MaterialRecordInfo record = Assert.Single(await env.RecordsAsync(), r => r.Id == leftover);
        Assert.True(record.IsPendingDeletion);
        CollectingLoggerFactory.LogEntry logged = Assert.Single(env.Logs.Entries, e => e.EventId == 1617);
        Assert.Equal(LogLevel.Information, logged.Level);
        Assert.Contains(leftover.Value, logged.Message, StringComparison.Ordinal);
        Assert.Contains("window-7", logged.Message, StringComparison.Ordinal); // the default grace policy: the recovery window
        CollectingLoggerFactory.LogEntry run = Assert.Single(env.Logs.Entries, e => e.EventId == 1616);
        Assert.Equal(LogLevel.Debug, run.Level);
        Assert.Contains("1 destroyed records", run.Message, StringComparison.Ordinal);
        Assert.DoesNotContain((await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct)).Findings, f => f.Code == LeftoverSweep.FindingCode);

        // The committed versions are untouched.
        using KvReadResult? read = await env.Kv.ReadAsync(env.Client, env.Mount, "app/db", null, Ct);
        Assert.Equal(2, read!.Version.Version);
        env.AssertNoSecretLogged();
    }

    [Fact]
    public async Task Under_the_purge_policy_a_leftover_is_purged()
    {
        using Env env = new(DestroyPolicy.Purge);
        MaterialRecordId leftover = await env.LeaveTaggedLeftoverAsync();
        env.Material.FailDeletion = false;

        Assert.Equal(new LeftoverSweepResult(1, Completed: true), await LeftoverSweep.SweepAsync(env.Namespace, Later(), MinimumAge, env.Logs.CreateLogger("sweep"), Ct));

        Assert.DoesNotContain(await env.RecordsAsync(), r => r.Id == leftover);
        Assert.Contains("; its deletion was requested (purge)", Assert.Single(env.Logs.Entries, e => e.EventId == 1617).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_young_leftover_is_left_for_a_later_sweep()
    {
        using Env env = new();
        MaterialRecordId leftover = await env.LeaveTaggedLeftoverAsync();
        env.Material.FailDeletion = false;

        Assert.Equal(new LeftoverSweepResult(0, Completed: true), await LeftoverSweep.SweepAsync(env.Namespace, TimeProvider.System, MinimumAge, env.Logs.CreateLogger("sweep"), Ct));

        Assert.False(Assert.Single(await env.RecordsAsync(), r => r.Id == leftover).IsPendingDeletion);
        Assert.Contains("0 destroyed records", Assert.Single(env.Logs.Entries, e => e.EventId == 1616).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_destroyed_version_that_its_secret_still_refers_to_is_not_touched()
    {
        // A Destroy tags its record and keeps it referenced until the retirement has requested the deletion.
        using Env env = new(allowDestroy: true);
        await env.Kv.WriteAsync(env.Client, env.Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"" + Secret + "\"}"), null, Ct);
        await env.Kv.DestroyAsync(env.Client, env.Mount, "app/db", [1], Ct);
        Assert.Contains(await env.RecordsAsync(), r => r.IsDestroyed && !r.IsPendingDeletion);

        Assert.Equal(new LeftoverSweepResult(0, Completed: true), await LeftoverSweep.SweepAsync(env.Namespace, Later(), MinimumAge, env.Logs.CreateLogger("sweep"), Ct));

        Assert.DoesNotContain(await env.RecordsAsync(), r => r.IsPendingDeletion);
        Assert.DoesNotContain(env.Logs.Entries, e => e.EventId == 1617);
        Assert.DoesNotContain((await MetadataConsistencyChecker.CheckAsync(env.Namespace, deep: false, Ct)).Findings, f => f.Code == LeftoverSweep.FindingCode);
    }

    [Fact]
    public async Task The_sweep_deletes_nothing_while_the_check_finds_errors()
    {
        // An unreadable document could hold the only reference to a record.
        using Env env = new();
        MaterialRecordId leftover = await env.LeaveTaggedLeftoverAsync();
        env.Material.FailDeletion = false;
        MetaEntry entry = Assert.Single(await env.KvEntriesAsync());
        byte[] body = entry.Document.Body.ToArray();
        body[10] ^= 1;
        Assert.NotNull(await env.Fixture.Metadata.TryReplaceAsync(entry.Key, entry.Document with { Body = body }, entry.ETag, Ct));

        Assert.Equal(new LeftoverSweepResult(0, Completed: false), await LeftoverSweep.SweepAsync(env.Namespace, Later(), MinimumAge, env.Logs.CreateLogger("sweep"), Ct));

        CollectingLoggerFactory.LogEntry skipped = Assert.Single(env.Logs.Entries, e => e.EventId == 1618);
        Assert.Equal(LogLevel.Warning, skipped.Level);
        Assert.False(Assert.Single(await env.RecordsAsync(), r => r.Id == leftover).IsPendingDeletion);
    }

    [Fact]
    public async Task A_failed_deletion_is_logged_and_left_for_the_next_sweep()
    {
        using Env env = new();
        MaterialRecordId leftover = await env.LeaveTaggedLeftoverAsync(); // deletion keeps failing

        Assert.Equal(new LeftoverSweepResult(0, Completed: true), await LeftoverSweep.SweepAsync(env.Namespace, Later(), MinimumAge, env.Logs.CreateLogger("sweep"), Ct));

        CollectingLoggerFactory.LogEntry failed = Assert.Single(env.Logs.Entries, e => e.EventId == 1619);
        Assert.Equal(LogLevel.Warning, failed.Level);
        Assert.Contains(leftover.Value, failed.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(StorageUnavailableException), failed.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("deletion failed in the test store", failed.Message, StringComparison.Ordinal);
    }

    // Two hours after now, so that the records just written are older than the minimum age.
    private static OffsetClock Later() => new(TimeSpan.FromHours(2));

    private sealed class OffsetClock(TimeSpan offset) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + offset;
    }

    private sealed class Env : IDisposable
    {
        public Env(DestroyPolicy? policy = null, bool allowDestroy = false)
        {
            Metadata = new FailingMetadataStore(new InMemoryMetadataStore());
            Material = new SwitchableMaterialStore(new InMemoryMaterialStore(TimeProvider.System));
            NamespaceOptions options = new() { AllowDestroy = allowDestroy, DestroyPolicy = policy ?? new NamespaceOptions().DestroyPolicy };
            Fixture = new ServiceFixture(options, Metadata, Material);
            Kv = new KvService(Fixture.Registry, Fixture.Clock, Logs.CreateLogger<KvService>());
            Mount = new KvMount("secret", Fixture.Namespace, KvWritePolicy.Versioned);
            Client = Fixture.Client with { Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy };
        }

        public CollectingLoggerFactory Logs { get; } = new();

        public FailingMetadataStore Metadata { get; }

        public SwitchableMaterialStore Material { get; }

        public ServiceFixture Fixture { get; }

        public KvService Kv { get; }

        public KvMount Mount { get; }

        public GatewayPrincipal Client { get; }

        public GatewayNamespace Namespace => Fixture.Registry.GetNamespace(Fixture.Namespace);

        // A KV write whose version list write fails without taking effect, while the material store refuses deletions: its
        // record is tagged as destroyed and queued in the KvService. A retry then commits the version. The returned
        // record stays when this KvService is gone, as after a restart.
        public async Task<MaterialRecordId> LeaveTaggedLeftoverAsync()
        {
            await Kv.WriteAsync(Client, Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"one\"}"), null, Ct);
            Material.FailDeletion = true;
            Metadata.FailNextReplace();
            await Assert.ThrowsAsync<StorageUnavailableException>(() => Kv.WriteAsync(Client, Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"" + Secret + "\"}"), null, Ct));
            Assert.Equal(2, (await Kv.WriteAsync(Client, Mount, "app/db", Encoding.UTF8.GetBytes("{\"v\":\"" + Secret + "\"}"), null, Ct)).Version);
            Assert.Single(Logs.Entries, e => e.EventId == 1610); // tagged as destroyed
            return Assert.Single(await RecordsAsync(), r => r.IsDestroyed).Id;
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

        public async Task<List<MetaEntry>> KvEntriesAsync()
        {
            List<MetaEntry> entries = [];
            MetaFilter kv = new(MetadataLayout.KvPrefix, new Dictionary<string, string>(StringComparer.Ordinal));
            await foreach (MetaEntry entry in Fixture.Metadata.QueryAsync(new MetaPartition(Fixture.Namespace), kv, new MetaPage(null, 100), Ct))
            {
                entries.Add(entry);
            }

            return entries;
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
            Kv.Dispose();
            Fixture.Dispose();
            Logs.Dispose();
        }
    }

    // A material store whose deletions can be made to fail, as when the backend is unavailable.
    private sealed class SwitchableMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public bool FailDeletion { get; set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => FailDeletion ? throw new StorageUnavailableException("deletion failed in the test store") : inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await foreach (MaterialRecordInfo info in inner.ListAsync(partition, cancellationToken))
            {
                yield return info;
            }
        }
    }
}
