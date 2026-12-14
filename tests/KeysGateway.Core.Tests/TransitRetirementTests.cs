using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Tests;

/// <summary>Transit key deletion: its permission checks, the end of the generation and material retirement.</summary>
public sealed class TransitRetirementTests
{
    private const GatewayPermissions All =
        GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy;

    private static readonly byte[] Secret = Encoding.UTF8.GetBytes("the quick brown fox jumps over the lazy dog");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Delete_NeedsDestroy_AllowDestroy_DeletionAllowed()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(DestroyPolicy.Immediate, logs: logs);
        await env.CreateAsync("orders", deletionAllowed: false);

        // Without the Destroy permission.
        GatewayPrincipal noDestroy = env.Client with { Permissions = All & ~GatewayPermissions.Destroy };
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.DeleteKeyAsync(noDestroy, env.Mount, "orders", Ct));
        Assert.Equal(GatewayError.PermissionDenied, ex.Error);

        // Without deletion_allowed on the key.
        ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Equal("error deleting policy orders: deletion is not allowed for this key", ex.Message);
        AssertRefusal(logs, "deletion-not-allowed");

        // A missing key.
        ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.DeleteKeyAsync(env.Client, env.Mount, "missing", Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Equal("error deleting policy missing: could not delete key; not found", ex.Message);

        Assert.NotNull(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.All(await env.RecordsAsync(), r => Assert.False(r.IsDestroyed || r.IsPendingDeletion));

        // Without AllowDestroy on the namespace, even with deletion_allowed.
        using CollectingLoggerFactory disabledLogs = new();
        using Env disabled = new(DestroyPolicy.Immediate, allowDestroy: false, logs: disabledLogs);
        await disabled.CreateAsync("orders", deletionAllowed: true);
        ex = await Assert.ThrowsAsync<GatewayException>(() => disabled.Transit.DeleteKeyAsync(disabled.Client, disabled.Mount, "orders", Ct));
        Assert.Equal(GatewayError.PermissionDenied, ex.Error);
        AssertRefusal(disabledLogs, "destruction-disabled");
        Assert.NotNull(await disabled.Transit.ReadKeyAsync(disabled.Client, disabled.Mount, "orders", Ct));

        // With all three.
        await env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "orders", new TransitKeyConfigChange { DeletionAllowed = true }, Ct);
        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.Empty(await env.Transit.ListKeysAsync(env.Client, env.Mount, Ct));

        static void AssertRefusal(CollectingLoggerFactory logs, string reason)
        {
            CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 1591);
            Assert.Equal(LogLevel.Debug, refused.Level);
            Assert.Contains(reason, refused.Message, StringComparison.Ordinal);
            Assert.Contains("orders", refused.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Delete_EndsGeneration_RecreateStartsNewKey()
    {
        using Env env = new(DestroyPolicy.Grace(30));
        await env.CreateAsync("orders", deletionAllowed: true);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        string ciphertext = (await env.EncryptOneAsync("orders", keyVersion: 1)).Ciphertext!;

        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.DecryptOneAsync("orders", ciphertext));
        Assert.Equal("encryption key not found", ex.Message);

        // The name starts a new key: version 1 again, with new material and default settings.
        await env.CreateAsync("orders", deletionAllowed: false);
        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal(1, info!.LatestVersion);
        Assert.False(info.DeletionAllowed);
        Assert.Equal(["orders"], await env.Transit.ListKeysAsync(env.Client, env.Mount, Ct));
        Assert.Equal(TransitItemError.DecryptionFailed, (await env.DecryptOneAsync("orders", ciphertext)).Error);
        Assert.Equal(3, (await env.RecordsAsync()).Count);
    }

    [Fact]
    public async Task Delete_ZeroesCachedVersions()
    {
        using Env env = new(DestroyPolicy.Grace(30), cacheTtl: TimeSpan.FromMinutes(15));
        await env.CreateAsync("orders", deletionAllowed: true);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.EncryptOneAsync("orders", keyVersion: 1);
        await env.EncryptOneAsync("orders", keyVersion: 2);
        Assert.Equal(2, env.Cache!.Count);

        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.Equal(0, env.Cache.Count);
    }

    [Theory]
    [InlineData(DestroyMode.Grace)]
    [InlineData(DestroyMode.Immediate)]
    [InlineData(DestroyMode.Purge)]
    public async Task Delete_FollowsDestroyPolicy(DestroyMode mode)
    {
        DestroyPolicy policy = mode switch
        {
            DestroyMode.Grace => DestroyPolicy.Grace(30),
            DestroyMode.Immediate => DestroyPolicy.Immediate,
            _ => DestroyPolicy.Purge,
        };
        using CollectingLoggerFactory logs = new();
        using Env env = new(policy, logs: logs);
        await env.CreateAsync("orders", deletionAllowed: true);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        List<string> keyForms = await env.KeyFormsAsync();

        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);

        CollectingLoggerFactory.LogEntry deleted = Assert.Single(logs.Entries, e => e.EventId == 1590);
        Assert.Equal(LogLevel.Information, deleted.Level);
        Assert.Contains("orders", deleted.Message, StringComparison.Ordinal);
        Assert.Contains(mode.ToString(), deleted.Message, StringComparison.Ordinal);

        List<MaterialRecordInfo> records = await env.RecordsAsync();
        switch (mode)
        {
            case DestroyMode.Grace:
                Assert.Equal(2, records.Count);
                Assert.All(records, r => Assert.True(r.IsDestroyed && !r.IsPendingDeletion));
                Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1593));
                Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1595));

                env.Fixture.Clock.Advance(TimeSpan.FromDays(29));
                Assert.Equal(0, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
                Assert.All(await env.RecordsAsync(), r => Assert.False(r.IsPendingDeletion));

                env.Fixture.Clock.Advance(TimeSpan.FromDays(1));
                Assert.Equal(2, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
                Assert.All(await env.RecordsAsync(), r => Assert.True(r.IsDestroyed && r.IsPendingDeletion));
                Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1594));
                break;
            case DestroyMode.Immediate:
                Assert.Equal(2, records.Count);
                Assert.All(records, r => Assert.True(r.IsDestroyed && r.IsPendingDeletion));
                Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1594));
                break;
            default:
                Assert.Empty(records);
                break;
        }

        // Nothing is left to do, and a second pass is idempotent.
        Assert.Equal(0, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.Contains(logs.Entries, e => e is { EventId: 1597, Level: LogLevel.Debug });
        Assert.All(logs.Entries, e => Assert.All(keyForms, f => Assert.DoesNotContain(f, e.Message, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Retire_RetriesAfterBackendFailure()
    {
        using CollectingLoggerFactory logs = new();
        LifecycleTests.FlakyMaterialStore flaky = new();
        using Env env = new(DestroyPolicy.Immediate, material: flaky, logs: logs);
        await env.CreateAsync("orders", deletionAllowed: true);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.CreateAsync("other", deletionAllowed: true);

        flaky.Fail = true;
        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct)); // gone at once, whatever the backend did
        Assert.All(await env.RecordsAsync(), r => Assert.False(r.IsDestroyed));
        CollectingLoggerFactory.LogEntry[] deferred = [.. logs.Entries.Where(e => e.EventId == 1592)];
        Assert.Equal(2, deferred.Length); // one per version
        Assert.All(deferred, e => Assert.Equal(LogLevel.Warning, e.Level));
        Assert.All(deferred, e => Assert.Contains(nameof(StorageUnavailableException), e.Message, StringComparison.Ordinal));
        Assert.Equal(0, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));

        flaky.Fail = false;
        Assert.Equal(2, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        List<MaterialRecordInfo> records = await env.RecordsAsync();
        Assert.Equal(2, records.Count(r => r.IsDestroyed && r.IsPendingDeletion));
        Assert.Single(records, r => !r.IsDestroyed && !r.IsPendingDeletion); // the other key is untouched
        Assert.Equal(0, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));
        Assert.Equal(TransitItemError.None, (await env.EncryptOneAsync("other")).Error);
    }

    [Fact]
    public async Task Retire_RecordAlreadyPurged_CountsAsDone()
    {
        using CollectingLoggerFactory logs = new();
        GoneAwareMaterialStore material = new();
        using Env env = new(DestroyPolicy.Immediate, material: material, logs: logs);
        await env.CreateAsync("orders", deletionAllowed: true);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        // The delete commits while the backend is down; then the records disappear before the reconciler runs.
        material.Fail = true;
        await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);
        material.Fail = false;
        foreach (MaterialRecordInfo info in await env.RecordsAsync())
        {
            await material.Inner.ScheduleDeletionAsync(new MaterialPartition(env.Fixture.Namespace), info.Id, DeletionMode.Purge, Ct);
        }

        Assert.Equal(2, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct));

        CollectingLoggerFactory.LogEntry[] gone = [.. logs.Entries.Where(e => e.EventId == 1596)];
        Assert.Equal(2, gone.Length);
        Assert.All(gone, e => Assert.Equal(LogLevel.Debug, e.Level));
        Assert.All(gone, e => Assert.Contains("transit/orders", e.Message, StringComparison.Ordinal));
        Assert.Equal(0, await env.Transit.RetireDestroyedMaterialAsync(env.Fixture.Namespace, Ct)); // nothing left pending
    }

    // A material store that is unavailable while Fail is set, and that reports an absent record as a conflict, as the
    // cloud stores do for a record deleted behind the gateway's back.
    private sealed class GoneAwareMaterialStore : IMaterialStore
    {
        public KeysGateway.Core.Storage.InMemory.InMemoryMaterialStore Inner { get; } = new();

        public bool Fail { get; set; }

        public MaterialStoreCapabilities Capabilities => Inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => Inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => Inner.GetAsync(partition, id, cancellationToken);

        public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
        {
            await ThrowIfUnusableAsync(partition, id, cancellationToken);
            return await Inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);
        }

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => Inner.CancelDeletionAsync(partition, id, cancellationToken);

        public async Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        {
            await ThrowIfUnusableAsync(partition, id, cancellationToken);
            await Inner.MarkDestroyedAsync(partition, id, cancellationToken);
        }

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken)
            => Inner.ListAsync(partition, cancellationToken);

        private async Task ThrowIfUnusableAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
        {
            if (Fail)
            {
                throw new StorageUnavailableException("down");
            }

            if (await Inner.GetAsync(partition, id, cancellationToken) is null)
            {
                throw new StorageConflictException("gone");
            }
        }
    }

    private sealed class Env : IDisposable
    {
        private readonly IMaterialStore store;

        public Env(DestroyPolicy policy, bool allowDestroy = true, IMaterialStore? material = null, TimeSpan? cacheTtl = null, CollectingLoggerFactory? logs = null)
        {
            Fixture = new ServiceFixture(new NamespaceOptions { AllowDestroy = allowDestroy, DestroyPolicy = policy }, material: material);
            store = material ?? Fixture.Material;
            Cache = cacheTtl is { } ttl ? new TransitKeyCache(ttl, Fixture.Clock) : null;
            ILogger<TransitService> logger = logs is null
                ? Microsoft.Extensions.Logging.Abstractions.NullLogger<TransitService>.Instance
                : logs.CreateLogger<TransitService>();
            Transit = new TransitService(Fixture.Registry, Fixture.Clock, logger, Cache);
            Client = Fixture.Client with { Permissions = All };
        }

        public ServiceFixture Fixture { get; }

        public TransitKeyCache? Cache { get; }

        public TransitService Transit { get; }

        public TransitMount Mount => Fixture.TransitMount;

        public GatewayPrincipal Client { get; }

        public async Task CreateAsync(string name, bool deletionAllowed)
        {
            Assert.True(await Transit.CreateKeyAsync(Client, Mount, name, new TransitKeySettings(), Ct));
            if (deletionAllowed)
            {
                await Transit.ConfigureKeyAsync(Client, Mount, name, new TransitKeyConfigChange { DeletionAllowed = true }, Ct);
            }
        }

        public async Task<TransitItemResult> EncryptOneAsync(string name, int? keyVersion = null)
        {
            using KeyMaterial material = KeyMaterial.CopyFrom(Secret);
            return Assert.Single(await Transit.EncryptAsync(Client, Mount, name, [new TransitItem { Plaintext = material, KeyVersion = keyVersion }], null, Ct));
        }

        public async Task<TransitItemResult> DecryptOneAsync(string name, string ciphertext)
            => Assert.Single(await Transit.DecryptAsync(Client, Mount, name, [new TransitItem { Ciphertext = ciphertext }], Ct));

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> list = [];
            await foreach (MaterialRecordInfo info in store.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                list.Add(info);
            }

            return list;
        }

        // Every key version's material, whole and in halves, raw, Base64 and hex.
        public async Task<List<string>> KeyFormsAsync()
        {
            List<string> forms = [];
            foreach (MaterialRecordInfo info in await RecordsAsync())
            {
                ProtectedRecord record = (await store.GetAsync(new MaterialPartition(Fixture.Namespace), info.Id, Ct))!;
                (_, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, null, Fixture.Protector, Ct);
                using (material)
                {
                    foreach (byte[] bytes in new[] { material.Span.ToArray(), material.Span[..32].ToArray(), material.Span[32..].ToArray() })
                    {
                        forms.AddRange([Convert.ToBase64String(bytes), Convert.ToHexString(bytes), Convert.ToHexStringLower(bytes)]);
                    }
                }
            }

            return forms;
        }

        public void Dispose()
        {
            Transit.Dispose();
            Cache?.Dispose();
            Fixture.Dispose();
        }
    }
}
