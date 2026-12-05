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
        await foreach (MaterialRecordInfo info in store.ListAsync(Part, Ct))
        {
            Assert.NotEqual(default, info.Id);
        }

        secrets.NextFailure = FakeSecretsManager.Throttling();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Part, id, Ct));
        Assert.Equal(BackendHealthStatus.Healthy, (await store.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int expected in new[] { 8000, 8001, 8010, 8011, 8012, 8013, 8014, 8015, 8017, 8021, 8050, 8051 })
        {
            Assert.Contains(entries, e => e.EventId == expected);
        }

        Assert.Contains(entries, e => e.EventId == 8000 && e.Level == LogLevel.Debug && e.Message.Contains("CreateSecret on " + name, StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8001 && e.Message.Contains("ThrottlingException", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8050 && e.Message.Contains("SecretBinaryLength=" + (PayloadSecret.Length + 1), StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8017 && e.Message.Contains(AwsSecretsManagerMaterialStore.DestroyedStage, StringComparison.Ordinal));
        AssertAbsent(entries, PayloadSecret);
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
            Assert.DoesNotContain(value, entry.Message, StringComparison.OrdinalIgnoreCase);
        }
    }
}
