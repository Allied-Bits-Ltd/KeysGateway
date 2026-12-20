using System.Security.Cryptography;
using System.Text;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Aws.Tests;

public sealed class AwsLoggingTests : IDisposable
{
    private const string PayloadSecret = "sm-payload-secret-61c0de";
    private const string DekSecret = "kms-dek-secret-0123456789abcdef";

    private static readonly MaterialPartition Part = new(NamespaceId.Parse("pg-a"));
    private static readonly ProtectionContext Ctx = new(NamespaceId.Parse("pg-a"), "obj-1");

    private readonly FakeSecretsManager secrets = new();
    private readonly FakeKms kms = new();
    private readonly CollectingLoggerFactory logs = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        secrets.Dispose();
        kms.Dispose();
        logs.Dispose();
    }

    [Fact]
    public async Task A_moved_alias_and_a_wrap_with_another_key_are_logged()
    {
        ILogger logger = logs.CreateLogger("kms");
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Alias, Logger = logger }, kms);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        kms.AliasTarget = FakeKms.OtherArn;
        Assert.Equal(BackendHealthStatus.Unsafe, (await protector.CheckHealthAsync(Ct)).Status);
        CollectingLoggerFactory.LogEntry moved = Assert.Single(logs.Entries, e => e.EventId == 8037);
        Assert.Equal(LogLevel.Warning, moved.Level);
        Assert.Contains(FakeKms.OtherArn, moved.Message, StringComparison.Ordinal);

        kms.EncryptReportsKeyId = FakeKms.OtherArn;
        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(Encoding.ASCII.GetBytes(DekSecret), Ctx, Ct));
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 8036);
        Assert.Equal(LogLevel.Error, refused.Level);
        Assert.Contains(FakeKms.Arn, refused.Message, StringComparison.Ordinal);
        AssertAbsent(logs.Entries, DekSecret);
    }

    [Fact]
    public async Task Secrets_manager_calls_and_decisions_are_logged_without_secret_values()
    {
        ILogger logger = logs.CreateLogger("sm");
        using AwsSecretsManagerMaterialStore store = new(new AwsSecretsManagerStoreOptions { Region = "eu-central-1", Prefix = "kg-test", Logger = logger }, secrets);
        MaterialRecordId id = MaterialRecordId.New();
        MaterialRecordId other = MaterialRecordId.New();
        ProtectedRecord record = new(1, Encoding.ASCII.GetBytes(PayloadSecret));
        string name = "kg-test/pg-a/" + id.Value;

        await store.PutAsync(Part, id, record, Ct);
        await store.PutAsync(Part, id, record, Ct); // idempotent retry, accepted by Secrets Manager itself
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 1, 2 }), Ct));
        MaterialRecordId seeded = MaterialRecordId.New();
        secrets.Seed("kg-test/pg-a/" + seeded.Value, [1, .. Encoding.ASCII.GetBytes(PayloadSecret)]);
        await store.PutAsync(Part, seeded, record, Ct); // the first response was lost: read back and compared
        Assert.NotNull(await store.GetAsync(Part, id, Ct));
        await store.PutAsync(Part, other, record, Ct);
        await store.MarkDestroyedAsync(Part, other, Ct);
        Assert.Null(await store.GetAsync(Part, other, Ct));
        Assert.NotNull(await store.ScheduleDeletionAsync(Part, id, DeletionMode.Window(10), Ct));
        Assert.Null(await store.ScheduleDeletionAsync(Part, id, DeletionMode.Window(10), Ct));
        await store.MarkDestroyedAsync(Part, id, Ct); // scheduled already: event 8053, no error
        await foreach (MaterialRecordInfo info in store.ListAsync(Part, Ct))
        {
            Assert.NotEqual(default, info.Id);
        }

        secrets.NextFailure = FakeSecretsManager.Throttling();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Part, id, Ct));
        Assert.Equal(BackendHealthStatus.Healthy, (await store.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int expected in new[] { 8000, 8001, 8010, 8011, 8012, 8013, 8014, 8015, 8017, 8021, 8050, 8051, 8053 })
        {
            Assert.Contains(entries, e => e.EventId == expected);
        }

        Assert.Contains(entries, e => e.EventId == 8000 && e.Level == LogLevel.Debug && e.Message.Contains("CreateSecret on " + name, StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8001 && e.Message.Contains("ThrottlingException", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8050 && e.Message.Contains("SecretBinaryLength=" + (PayloadSecret.Length + 1), StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8017 && e.Message.Contains(AwsSecretsManagerMaterialStore.DestroyedStage, StringComparison.Ordinal));
        AssertAbsent(entries, PayloadSecret);
    }

    [Theory]
    [InlineData(DeletionKind.Window)]
    [InlineData(DeletionKind.Purge)]
    public async Task A_deletion_refused_for_another_reason_than_a_schedule_is_a_refused_conflict(DeletionKind kind)
    {
        ILogger logger = logs.CreateLogger("sm");
        using AwsSecretsManagerMaterialStore store = new(new AwsSecretsManagerStoreOptions { Region = "eu-central-1", Prefix = "kg-test", Logger = logger }, secrets);
        MaterialRecordId id = MaterialRecordId.New();
        string name = "kg-test/pg-a/" + id.Value;
        await store.PutAsync(Part, id, new ProtectedRecord(1, Encoding.ASCII.GetBytes(PayloadSecret)), Ct);
        secrets.Replicated.Add(name);

        DeletionMode mode = kind == DeletionKind.Window ? DeletionMode.Window(10) : DeletionMode.Purge;
        StorageConflictException ex = await Assert.ThrowsAsync<StorageConflictException>(() => store.ScheduleDeletionAsync(Part, id, mode, Ct));
        Assert.Equal(StorageConflictReason.Refused, ex.Reason);
        Assert.Contains("InvalidRequestException", ex.Message, StringComparison.Ordinal);
        Assert.False(secrets.IsPendingDeletion(name));

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 8055);
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Contains(name, refused.Message, StringComparison.Ordinal);
        Assert.Contains(kind.ToString(), refused.Message, StringComparison.Ordinal);
        Assert.Contains("InvalidRequestException", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 8014); // not recorded as already scheduled
        AssertAbsent(logs.Entries, PayloadSecret);
        AssertAbsent(logs.Entries, "replica regions"); // the SDK exception's message
    }

    [Fact]
    public async Task A_window_deletion_of_a_scheduled_secret_is_confirmed_before_it_counts_as_done()
    {
        ILogger logger = logs.CreateLogger("sm");
        using AwsSecretsManagerMaterialStore store = new(new AwsSecretsManagerStoreOptions { Region = "eu-central-1", Prefix = "kg-test", Logger = logger }, secrets);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Part, id, new ProtectedRecord(1, Encoding.ASCII.GetBytes(PayloadSecret)), Ct);
        Assert.NotNull(await store.ScheduleDeletionAsync(Part, id, DeletionMode.Window(10), Ct));

        Assert.Null(await store.ScheduleDeletionAsync(Part, id, DeletionMode.Window(10), Ct));
        Assert.Contains(logs.Entries, e => e.EventId == 8014 && e.Message.Contains("already-scheduled", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 8000 && e.Message.Contains("DescribeSecret", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 8055);
    }

    [Fact]
    public async Task Health_after_an_alias_move_checks_the_pinned_key()
    {
        ILogger logger = logs.CreateLogger("kms");
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Alias, Logger = logger }, kms);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status); // pins FakeKms.Arn

        // The alias now names a healthy key, but the pinned key, which still wraps every new data key, is disabled.
        kms.AliasTarget = FakeKms.OtherArn;
        kms.State = Amazon.KeyManagementService.KeyState.Disabled;
        BackendHealth health = await protector.CheckHealthAsync(Ct);
        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        Assert.Contains(health.Problems, p => p.Contains("Disabled", StringComparison.Ordinal));
        Assert.Contains(FakeKms.Arn, kms.DescribeKeyIds);

        CollectingLoggerFactory.LogEntry pinned = Assert.Single(logs.Entries, e => e.EventId == 8054);
        Assert.Equal(LogLevel.Debug, pinned.Level);
        Assert.Contains(FakeKms.Arn, pinned.Message, StringComparison.Ordinal);
        Assert.Contains(logs.Entries, e => e.EventId == 8034 && e.Message.Contains("Disabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Kms_calls_and_key_checks_are_logged_without_key_material()
    {
        ILogger logger = logs.CreateLogger("kms");
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Alias, Logger = logger }, kms);
        byte[] dek = Encoding.ASCII.GetBytes(DekSecret);

        WrappedKey wrapped = await protector.WrapAsync(dek, Ctx, Ct);
        using (KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Ctx, Ct))
        {
            Assert.True(unwrapped.FixedTimeEquals(dek));
        }

        WrappedKey foreign = wrapped with { KeyId = "arn:aws:kms:eu-central-1:999999999999:key/other" };
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(foreign, Ctx, Ct));
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int expected in new[] { 8000, 8030, 8032, 8034, 8050, 8051, 8052 })
        {
            Assert.Contains(entries, e => e.EventId == expected);
        }

        Assert.Contains(entries, e => e.EventId == 8030 && e.Message.Contains(FakeKms.Arn, StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8050 && e.Message.Contains("PlaintextLength=" + dek.Length, StringComparison.Ordinal));
        AssertAbsent(entries, DekSecret);
        AssertAbsent(entries, Convert.ToBase64String(dek));
        AssertAbsent(entries, Convert.ToBase64String(wrapped.Ciphertext.Span));
        AssertAbsent(entries, Convert.ToHexString(wrapped.Ciphertext.Span[..16]));
    }

    private static void AssertAbsent(IReadOnlyList<CollectingLoggerFactory.LogEntry> entries, string value)
    {
        foreach (CollectingLoggerFactory.LogEntry entry in entries)
        {
            Assert.DoesNotContain(value, entry.Text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
