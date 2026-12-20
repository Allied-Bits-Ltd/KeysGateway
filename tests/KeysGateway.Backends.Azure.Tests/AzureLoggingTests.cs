using System.Security.Cryptography;
using System.Text;

using KeysGateway.Backends.Azure.Tests.Fakes;
using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureLoggingTests : IDisposable
{
    private const string PayloadSecret = "kv-payload-secret-5e17ab";
    private const string DekSecret = "kv-dek-secret-0123456789abcdef!";

    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");
    private static readonly MaterialPartition Partition = new(Ns);
    private static readonly ProtectionContext Context = new(Ns, "obj:abc");

    private readonly CollectingLoggerFactory logs = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => logs.Dispose();

    [Fact]
    public async Task A_purge_refused_by_purge_protection_is_a_warning_with_the_recoverable_date()
    {
        FakeSecretClient client = new() { PurgeProtection = true };
        AzureKeyVaultSecretsMaterialStore store = new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, Prefix = "kg", Logger = logs.CreateLogger("secrets") },
            client);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, Encoding.ASCII.GetBytes(PayloadSecret)), Ct);
        DateTimeOffset? recoverable = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct);

        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 8120);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains(recoverable!.Value.ToString("O", System.Globalization.CultureInfo.InvariantCulture), warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(PayloadSecret, warning.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Secret_store_calls_and_decisions_are_logged_without_secret_values()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, Prefix = "kg", Logger = logs.CreateLogger("secrets") },
            client);
        MaterialRecordId id = MaterialRecordId.New();
        MaterialRecordId other = MaterialRecordId.New();
        ProtectedRecord record = new(1, Encoding.ASCII.GetBytes(PayloadSecret));

        await store.PutAsync(Partition, id, record, Ct);
        await store.PutAsync(Partition, id, record, Ct); // idempotent retry
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 1 }), Ct));
        Assert.NotNull(await store.GetAsync(Partition, id, Ct));
        Assert.Null(await store.GetAsync(Partition, other, Ct));
        await store.PutAsync(Partition, other, record, Ct);
        await store.MarkDestroyedAsync(Partition, other, Ct);
        Assert.Null(await store.GetAsync(Partition, other, Ct));
        Assert.NotNull(await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(30), Ct));
        Assert.NotNull(await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(30), Ct));
        Assert.True(await store.CancelDeletionAsync(Partition, id, Ct));
        await store.ScheduleDeletionAsync(Partition, other, DeletionMode.Purge, Ct);
        await foreach (MaterialRecordInfo info in store.ListAsync(Partition, Ct))
        {
            Assert.Equal(id, info.Id);
        }

        Assert.Equal(BackendHealthStatus.Healthy, (await store.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int expected in new[] { 8100, 8101, 8110, 8111, 8112, 8113, 8114, 8116, 8117, 8118, 8119, 8150, 8151, 8154, 8155, 8156 })
        {
            Assert.Contains(entries, e => e.EventId == expected);
        }

        Assert.Contains(entries, e => e.EventId == 8101 && e.Message.Contains("404", StringComparison.Ordinal) && e.Message.Contains("SecretNotFound", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8112 && e.Message.Contains("destroyed", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8100 && e.Level == LogLevel.Debug && e.Message.Contains("SetSecret on kg-pg-a-" + id.Value, StringComparison.Ordinal));
        AssertAbsent(entries, PayloadSecret);
        AssertAbsent(entries, Convert.ToBase64String(Encoding.ASCII.GetBytes(PayloadSecret)));
    }

    [Fact]
    public async Task Key_protector_calls_and_decisions_are_logged_without_key_material()
    {
        using FakeKeyVault vault = new();
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionlessKeyId, Logger = logs.CreateLogger("keys") },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);
        byte[] dek = Encoding.ASCII.GetBytes(DekSecret);

        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        using (KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Context, Ct))
        {
            Assert.True(unwrapped.FixedTimeEquals(dek));
        }

        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, new ProtectionContext(Ns, "obj:other"), Ct));
        WrappedKey foreign = wrapped with { KeyId = "https://other-vault.vault.azure.net/keys/kek/0123" };
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(foreign, Context, Ct));

        vault.Rotate();
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);
        vault.Enabled = false;
        Assert.Equal(BackendHealthStatus.Unsafe, (await protector.CheckHealthAsync(Ct)).Status);
        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(dek, Context, Ct));
        vault.Enabled = true;
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int expected in new[] { 8100, 8130, 8131, 8132, 8134, 8136, 8137, 8150, 8151, 8152, 8153 })
        {
            Assert.Contains(entries, e => e.EventId == expected);
        }

        Assert.Contains(entries, e => e.EventId == 8132 && e.Message.Contains("context-mismatch", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8131 && e.Message.Contains("other-key", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 8152 && e.Message.Contains(dek.Length + "-byte", StringComparison.Ordinal));
        AssertAbsent(entries, DekSecret);
        AssertAbsent(entries, Convert.ToBase64String(dek));
        AssertAbsent(entries, Convert.ToBase64String(wrapped.Ciphertext.Span));
        AssertAbsent(entries, Convert.ToHexString(wrapped.Ciphertext.Span[..16]));
    }

    [Fact]
    public async Task An_unwrap_refused_by_key_vault_is_logged_with_the_status_and_error_code()
    {
        using FakeKeyVault vault = new();
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionlessKeyId, Logger = logs.CreateLogger("keys") },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);
        byte[] dek = Encoding.ASCII.GetBytes(DekSecret);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        vault.Enabled = false; // the fake answers unwrapKey on a disabled key with 403 Forbidden, as Key Vault does

        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, Context, Ct));

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 8133);
        Assert.Equal(LogLevel.Debug, refused.Level);
        Assert.Contains("Key Vault refused unwrap with " + wrapped.KeyId, refused.Message, StringComparison.Ordinal);
        Assert.Contains("(status 403, Forbidden)", refused.Message, StringComparison.Ordinal);
        AssertAbsent(logs.Entries, DekSecret);
        AssertAbsent(logs.Entries, Convert.ToBase64String(wrapped.Ciphertext.Span));
    }

    [Fact]
    public async Task A_new_current_version_of_a_versionless_key_is_a_warning_with_both_versions()
    {
        // Someone who can create or import a key version chooses the KEK of new DEKs.
        using FakeKeyVault vault = new();
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionlessKeyId, Logger = logs.CreateLogger("keys") },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);
        byte[] dek = Encoding.ASCII.GetBytes(DekSecret);
        string oldVersion = vault.CurrentVersion;
        _ = await protector.CheckHealthAsync(Ct);
        _ = await protector.CheckHealthAsync(Ct);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 8160);

        string newVersion = vault.Import(new string('c', 32));
        _ = await protector.CheckHealthAsync(Ct);
        _ = await protector.CheckHealthAsync(Ct);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);

        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 8160);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains($"from {oldVersion} to {newVersion}", warning.Message, StringComparison.Ordinal);
        Assert.Contains(newVersion, wrapped.KeyId, StringComparison.Ordinal);
        AssertAbsent(logs.Entries, DekSecret);
        AssertAbsent(logs.Entries, Convert.ToBase64String(wrapped.Ciphertext.Span));
    }

    [Fact]
    public async Task A_new_version_seen_before_the_first_health_check_is_compared_with_the_last_wrap()
    {
        using FakeKeyVault vault = new();
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionlessKeyId, Logger = logs.CreateLogger("keys") },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);
        string oldVersion = vault.CurrentVersion;
        _ = await protector.WrapAsync(Encoding.ASCII.GetBytes(DekSecret), Context, Ct);
        string newVersion = vault.Rotate();

        _ = await protector.CheckHealthAsync(Ct);

        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 8160);
        Assert.Contains($"from {oldVersion} to {newVersion}", warning.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_pinned_key_logs_no_version_change_and_refuses_a_wrap_under_another_version()
    {
        using FakeKeyVault vault = new();
        string pinned = vault.CurrentVersion;
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionedKeyId(pinned), Logger = logs.CreateLogger("keys") },
            vault.Client(FakeKeyVault.VersionlessKeyId), // a client that follows the current version
            new FakeKeyClient(vault),
            vault.Client);
        _ = await protector.CheckHealthAsync(Ct);
        string other = vault.Rotate();
        _ = await protector.CheckHealthAsync(Ct);

        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(Encoding.ASCII.GetBytes(DekSecret), Context, Ct));

        Assert.DoesNotContain(logs.Entries, e => e.EventId == 8160);
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 8161);
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Contains(other, refused.Message, StringComparison.Ordinal);
        Assert.Contains(pinned, refused.Message, StringComparison.Ordinal);
        AssertAbsent(logs.Entries, DekSecret);
    }

    [Fact]
    public async Task A_disabled_secret_is_recognized_by_its_error_code_and_logged_as_disabled()
    {
        // The inner error code SecretDisabled, not the message text, identifies it.
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, Prefix = "kg", Logger = logs.CreateLogger("secrets") },
            client);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, Encoding.ASCII.GetBytes(PayloadSecret)), Ct);
        client.Disable($"kg-pg-a-{id.Value}");

        Assert.Null(await store.GetAsync(Partition, id, Ct));

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 8112);
        Assert.Contains("disabled", refused.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry failed = Assert.Single(logs.Entries, e => e.EventId == 8101 && e.Message.Contains("HTTP 403", StringComparison.Ordinal));
        Assert.Contains("HTTP 403, error code Forbidden", failed.Message, StringComparison.Ordinal);
        AssertAbsent(logs.Entries, PayloadSecret);
        AssertAbsent(logs.Entries, "not allowed on a disabled secret");
    }

    [Fact]
    public void The_chosen_credential_is_logged_without_secrets()
    {
        _ = AzureCredentialFactory.Create(AzureCredentialKinds.ManagedIdentity, clientId: "00000000-0000-0000-0000-000000000001", logger: logs.CreateLogger("credential"));

        CollectingLoggerFactory.LogEntry entry = Assert.Single(logs.Entries);
        Assert.Equal(8104, entry.EventId);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Contains("ManagedIdentityCredential", entry.Message, StringComparison.Ordinal);
        Assert.Contains("00000000-0000-0000-0000-000000000001", entry.Message, StringComparison.Ordinal);
    }

    private static void AssertAbsent(IReadOnlyList<CollectingLoggerFactory.LogEntry> entries, string value)
    {
        foreach (CollectingLoggerFactory.LogEntry entry in entries)
        {
            Assert.DoesNotContain(value, entry.Text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
