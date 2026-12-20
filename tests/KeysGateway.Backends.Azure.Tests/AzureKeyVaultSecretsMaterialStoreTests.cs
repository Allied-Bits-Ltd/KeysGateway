using System.Security.Cryptography;
using System.Text;

using KeysGateway.Backends.Azure.Tests.Fakes;
using KeysGateway.Health;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureKeyVaultSecretsMaterialStoreTests
{
    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static MaterialPartition Partition => new(Ns);

    [Fact]
    public async Task Put_then_get_round_trips_the_payload()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(300);

        await store.PutAsync(Partition, id, new ProtectedRecord(3, payload), Ct);
        ProtectedRecord? got = await store.GetAsync(Partition, id, Ct);

        Assert.NotNull(got);
        Assert.Equal(3, got.FormatVersion);
        Assert.Equal(payload, got.Payload.ToArray());

        string name = $"kg-pg-a-{id.Value}";
        Assert.Equal([name], client.ActiveNames);
        (string value, string? contentType, IReadOnlyDictionary<string, string> tags) = client.Inspect(name);
        Assert.Equal(Convert.ToBase64String(payload), value);
        Assert.Equal("application/vnd.keysgateway.record+base64;v=3", contentType);
        Assert.Equal("pg-a", tags["kg-ns"]);
        Assert.Equal("3", tags["kg-format"]);
    }

    [Fact]
    public async Task Retrying_an_identical_put_is_idempotent()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        ProtectedRecord record = new(1, RandomNumberGenerator.GetBytes(64));

        await store.PutAsync(Partition, id, record, Ct);
        await store.PutAsync(Partition, id, record with { Payload = record.Payload.ToArray() }, Ct);

        Assert.Equal(1, client.SetCount);
    }

    [Fact]
    public async Task Conflicting_put_is_refused_and_never_overwrites()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] original = RandomNumberGenerator.GetBytes(64);
        byte[] other = RandomNumberGenerator.GetBytes(64);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, original), Ct);

        StorageConflictException ex = await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Partition, id, new ProtectedRecord(1, other), Ct));
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Partition, id, new ProtectedRecord(2, original), Ct));

        Assert.Equal(1, client.SetCount);
        Assert.Equal(original, (await store.GetAsync(Partition, id, Ct))!.Payload.ToArray());
        AssertNoSecretBytes(ex, original, other);
    }

    [Fact]
    public async Task Put_on_a_soft_deleted_name_maps_409_to_conflict()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(32);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);
        _ = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(30), Ct);

        StorageConflictException ex = await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct));

        Assert.Contains("deleted", ex.Message, StringComparison.OrdinalIgnoreCase);
        AssertNoSecretBytes(ex, payload);
    }

    [Fact]
    public async Task Get_returns_null_for_missing_disabled_and_deleted_records()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId disabled = MaterialRecordId.New();
        MaterialRecordId deleted = MaterialRecordId.New();
        await store.PutAsync(Partition, disabled, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct);
        await store.PutAsync(Partition, deleted, new ProtectedRecord(1, new byte[] { 4, 5, 6 }), Ct);
        client.Disable($"kg-pg-a-{disabled.Value}");
        _ = await store.ScheduleDeletionAsync(Partition, deleted, DeletionMode.Window(7), Ct);

        Assert.Null(await store.GetAsync(Partition, MaterialRecordId.New(), Ct));
        Assert.Null(await store.GetAsync(Partition, disabled, Ct));
        Assert.Null(await store.GetAsync(Partition, deleted, Ct));
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Partition, disabled, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct));
    }

    [Theory]
    [InlineData("Public network access is disabled and request is not from a trusted service nor via an approved private link.", "ForbiddenByConnection")]
    [InlineData("Operation get is not allowed on a disabled secret.", null)]
    [InlineData("The user does not have secrets get permission; the secret is not disabled.", "ForbiddenByPolicy")]
    public async Task A_403_without_the_SecretDisabled_code_is_access_denied_even_when_it_mentions_disabled(string message, string? innerCode)
    {
        // The message text used to decide; a denied read then looked like a disabled secret.
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct);
        client.Faults.FailWith = () => FakeResponse.Error(403, "Forbidden", message, innerCode);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Partition, id, Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.MarkDestroyedAsync(Partition, id, Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct));
    }

    [Theory]
    [InlineData("{\"error\":{\"code\":\"Forbidden\",\"message\":\"x\",\"innererror\":{\"code\":\"SecretDisabled\"}}}", "SecretDisabled")]
    [InlineData("{\"error\":{\"code\":\"Forbidden\",\"message\":\"x\",\"innererror\":{\"code\":\"Secret<Disabled>\\n\"}}}", "SecretDisabled")]
    [InlineData("{\"error\":{\"code\":\"Forbidden\",\"message\":\"x\"}}", null)]
    [InlineData("{\"error\":{\"code\":\"Forbidden\",\"innererror\":\"SecretDisabled\"}}", null)]
    [InlineData("[1,2]", null)]
    [InlineData("not json", null)]
    [InlineData("", null)]
    public void The_inner_error_code_is_read_from_the_response_body_only(string body, string? expected)
    {
        using FakeResponse response = new(403) { ContentStream = new MemoryStream(Encoding.UTF8.GetBytes(body)) };
        global::Azure.RequestFailedException ex = new(response);

        Assert.Equal(expected, AzureErrors.InnerErrorCode(ex));
        Assert.Equal(expected is not null, AzureKeyVaultSecretsMaterialStore.IsDisabledSecret(ex));
    }

    [Fact]
    public async Task Get_refuses_a_secret_that_is_not_a_material_record()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        client.Plant($"kg-pg-a-{id.Value}", "not-ours");

        await Assert.ThrowsAsync<InvalidDataException>(() => store.GetAsync(Partition, id, Ct));
    }

    [Fact]
    public async Task Window_deletion_hides_the_record_and_returns_the_vault_purge_date()
    {
        FakeSecretClient client = new() { RetentionDays = 14 };
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 9 }), Ct);

        DateTimeOffset? date = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(0), Ct);
        DateTimeOffset? again = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(30), Ct);

        Assert.Equal(client.Now.AddDays(14), date); // The vault's retention applies, not the requested window.
        Assert.Equal(date, again);
        Assert.Null(await store.GetAsync(Partition, id, Ct));
        MaterialRecordInfo info = Assert.Single(await ListAsync(store, Partition));
        Assert.Equal(id, info.Id);
        Assert.True(info.IsPendingDeletion);
    }

    [Fact]
    public async Task Cancelling_a_deletion_recovers_the_record()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(48);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);
        _ = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(7), Ct);

        Assert.True(await store.CancelDeletionAsync(Partition, id, Ct));
        Assert.False(await store.CancelDeletionAsync(Partition, id, Ct));
        Assert.False(await store.CancelDeletionAsync(Partition, MaterialRecordId.New(), Ct));
        Assert.Equal(payload, (await store.GetAsync(Partition, id, Ct))!.Payload.ToArray());
        Assert.False(Assert.Single(await ListAsync(store, Partition)).IsPendingDeletion);
    }

    [Fact]
    public async Task Purge_deletes_permanently()
    {
        FakeSecretClient client = new();
        ManualClock clock = new(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        AzureKeyVaultSecretsMaterialStore store = Store(client, clock: clock);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 1 }), Ct);

        DateTimeOffset? date = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct);

        Assert.Equal(clock.GetUtcNow(), date);
        Assert.Null(await store.GetAsync(Partition, id, Ct));
        Assert.Empty(await ListAsync(store, Partition));
        Assert.False(await store.CancelDeletionAsync(Partition, id, Ct));
        Assert.Null(await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct));
    }

    [Fact]
    public async Task Purge_of_an_already_soft_deleted_record_purges_it()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        _ = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(7), Ct);

        Assert.NotNull(await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct));
        Assert.Empty(await ListAsync(store, Partition));
    }

    [Fact]
    public async Task Purge_with_purge_protection_reports_the_record_as_recoverable_until_the_purge_date()
    {
        FakeSecretClient client = new() { PurgeProtection = true };
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(32);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);

        // The refused purge used to surface as a conflict that the core recorded as
        // "material gone". The store now reports the date until which the soft-deleted secret stays recoverable.
        DateTimeOffset? recoverable = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct);

        Assert.NotNull(recoverable);
        Assert.True(recoverable > DateTimeOffset.UtcNow);
        Assert.True(Assert.Single(await ListAsync(store, Partition)).IsPendingDeletion);
        Assert.True(await store.CancelDeletionAsync(Partition, id, Ct));
    }

    [Fact]
    public async Task Deleting_a_missing_record_returns_null()
    {
        AzureKeyVaultSecretsMaterialStore store = Store(new FakeSecretClient());

        Assert.Null(await store.ScheduleDeletionAsync(Partition, MaterialRecordId.New(), DeletionMode.Window(7), Ct));
        Assert.Null(await store.ScheduleDeletionAsync(Partition, MaterialRecordId.New(), DeletionMode.Purge, Ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.ScheduleDeletionAsync(Partition, MaterialRecordId.New(), default, Ct));
    }

    [Fact]
    public async Task MarkDestroyed_tags_the_record_keeps_value_and_tags_and_shows_in_listing()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        MaterialRecordId other = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(40);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);
        await store.PutAsync(Partition, other, new ProtectedRecord(1, payload), Ct);

        await store.MarkDestroyedAsync(Partition, id, Ct);
        await store.MarkDestroyedAsync(Partition, id, Ct);
        await store.MarkDestroyedAsync(Partition, MaterialRecordId.New(), Ct);

        List<MaterialRecordInfo> listed = await ListAsync(store, Partition);
        Assert.True(listed.Single(i => i.Id == id).IsDestroyed);
        Assert.False(listed.Single(i => i.Id == other).IsDestroyed);
        Assert.Equal(client.Now, listed.Single(i => i.Id == id).CreatedOn);
        Assert.Null(await store.GetAsync(Partition, id, Ct)); // destroyed material is never served
        Assert.Equal(payload, (await store.GetAsync(Partition, other, Ct))!.Payload.ToArray());
        IReadOnlyDictionary<string, string> tags = client.Inspect($"kg-pg-a-{id.Value}").Tags;
        Assert.Equal("pg-a", tags["kg-ns"]);
        Assert.Equal("true", tags["kg-destroyed"]);
        Assert.False(string.IsNullOrEmpty(client.Inspect($"kg-pg-a-{id.Value}").Value)); // the value is kept

        // The destroyed tag survives soft deletion, so a rebuild sees it on pending-deletion records too.
        _ = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(7), Ct);
        MaterialRecordInfo pending = (await ListAsync(store, Partition)).Single(i => i.Id == id);
        Assert.True(pending.IsDestroyed);
        Assert.True(pending.IsPendingDeletion);
    }

    [Fact]
    public async Task Partitions_and_prefixes_are_isolated()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        AzureKeyVaultSecretsMaterialStore otherPrefix = Store(client, prefix: "kgb");
        MaterialPartition a = new(NamespaceId.Parse("a"));
        MaterialPartition ab = new(NamespaceId.Parse("a-b"));
        MaterialRecordId inA = MaterialRecordId.New();
        MaterialRecordId inAb = MaterialRecordId.New();
        MaterialRecordId inOther = MaterialRecordId.New();
        await store.PutAsync(a, inA, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        await store.PutAsync(ab, inAb, new ProtectedRecord(1, new byte[] { 2 }), Ct);
        await otherPrefix.PutAsync(a, inOther, new ProtectedRecord(1, new byte[] { 3 }), Ct);
        client.Plant("unrelated-secret", "x");

        Assert.Equal([inA], (await ListAsync(store, a)).Select(i => i.Id));
        Assert.Equal([inAb], (await ListAsync(store, ab)).Select(i => i.Id));
        Assert.Equal([inOther], (await ListAsync(otherPrefix, a)).Select(i => i.Id));
        Assert.Null(await store.GetAsync(ab, inA, Ct));
        Assert.Null(await store.GetAsync(a, inOther, Ct));
        Assert.Null(await otherPrefix.GetAsync(a, inA, Ct));
    }

    [Theory]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    [InlineData(0)]
    public async Task Throttling_and_server_errors_map_to_unavailable(int status)
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(32);
        await store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);
        client.Faults.FailWithStatus = status;

        StorageUnavailableException put = await Assert.ThrowsAsync<StorageUnavailableException>(() => store.PutAsync(Partition, MaterialRecordId.New(), new ProtectedRecord(1, payload), Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Partition, id, Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(async () => await ListAsync(store, Partition));

        Assert.Null(put.InnerException);
        AssertNoSecretBytes(put, payload);
    }

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    public async Task Access_denied_maps_to_unavailable_with_a_safe_message(int status)
    {
        FakeSecretClient client = new();
        client.Faults.FailWithStatus = status;
        AzureKeyVaultSecretsMaterialStore store = Store(client);

        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Partition, MaterialRecordId.New(), Ct));

        Assert.Contains("denied access", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Other_service_errors_map_to_invalid_operation()
    {
        FakeSecretClient client = new();
        client.Faults.FailWithStatus = 400;

        await Assert.ThrowsAsync<InvalidOperationException>(() => Store(client).GetAsync(Partition, MaterialRecordId.New(), Ct));
    }

    [Fact]
    public async Task Hanging_calls_time_out_as_unavailable()
    {
        FakeSecretClient client = new();
        client.Faults.Hang = true;
        AzureKeyVaultSecretsMaterialStore store = Store(client, timeout: TimeSpan.FromMilliseconds(100));

        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(() => store.GetAsync(Partition, MaterialRecordId.New(), Ct));

        Assert.Contains("timeout", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Caller_cancellation_is_not_reported_as_unavailable()
    {
        FakeSecretClient client = new();
        client.Faults.Hang = true;
        AzureKeyVaultSecretsMaterialStore store = Store(client, timeout: TimeSpan.FromSeconds(30));
        using CancellationTokenSource cts = new(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.GetAsync(Partition, MaterialRecordId.New(), cts.Token));
    }

    [Fact]
    public async Task Oversize_payloads_are_rejected_and_the_maximum_fits_the_vault_limit()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);
        MaterialRecordId id = MaterialRecordId.New();

        await Assert.ThrowsAsync<ArgumentException>(() => store.PutAsync(Partition, MaterialRecordId.New(), new ProtectedRecord(1, new byte[(18 * 1024) + 1]), Ct));
        await store.PutAsync(Partition, id, new ProtectedRecord(1, new byte[18 * 1024]), Ct);

        Assert.Equal(18 * 1024, store.Capabilities.MaxRecordSize);
        Assert.True(client.Inspect($"kg-pg-a-{id.Value}").Value.Length <= 25_000);
        Assert.Equal(1, client.SetCount);
    }

    [Fact]
    public void Capabilities_describe_key_vault_secrets()
    {
        MaterialStoreCapabilities caps = Store(new FakeSecretClient()).Capabilities;

        Assert.Equal(new MaterialStoreCapabilities("azure-key-vault-secrets", 18 * 1024, 7, 90, SupportsPurge: true, IsDurableReplicated: true), caps);
    }

    [Theory]
    [InlineData("")]
    [InlineData("kg-x")]
    [InlineData("kg_x")]
    [InlineData("abcdefghijabcdefghijabcdefghijabcdefg")]
    public void Invalid_prefixes_are_rejected(string prefix)
        => Assert.Throws<ArgumentException>(() => Store(new FakeSecretClient(), prefix: prefix));

    [Fact]
    public void Invalid_options_are_rejected()
    {
        FakeSecretClient client = new();
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultSecretsMaterialStore(new AzureKeyVaultSecretsStoreOptions { VaultUri = new Uri("http://insecure.vault.azure.net/") }, client));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultSecretsMaterialStore(new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, OperationTimeout = TimeSpan.Zero }, client));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultSecretsMaterialStore(new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, MaxRetries = -1 }, client));
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultSecretsMaterialStore(null!, client));
    }

    [Fact]
    public async Task Health_is_healthy_degraded_or_unsafe()
    {
        FakeSecretClient client = new();
        AzureKeyVaultSecretsMaterialStore store = Store(client);

        BackendHealth healthy = await store.CheckHealthAsync(Ct);
        client.Faults.FailWithStatus = 503;
        BackendHealth degraded = await store.CheckHealthAsync(Ct);
        client.Faults.FailWithStatus = 403;
        BackendHealth denied = await store.CheckHealthAsync(Ct);
        client.Faults.FailWithStatus = null;
        client.Faults.Hang = true;
        BackendHealth hung = await Store(client, timeout: TimeSpan.FromMilliseconds(100)).CheckHealthAsync(Ct);

        Assert.Equal(BackendHealthStatus.Healthy, healthy.Status);
        Assert.Empty(healthy.Problems);
        Assert.Equal("azure-key-vault-secrets:fake-vault.vault.azure.net/kg", healthy.Component);
        Assert.Equal(BackendHealthStatus.Degraded, degraded.Status);
        Assert.Equal(BackendHealthStatus.Unsafe, denied.Status);
        Assert.Equal(BackendHealthStatus.Degraded, hung.Status);
    }

    internal static AzureKeyVaultSecretsMaterialStore Store(FakeSecretClient client, string prefix = "kg", TimeSpan? timeout = null, TimeProvider? clock = null)
        => new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = FakeSecretClient.Vault, Prefix = prefix, OperationTimeout = timeout ?? TimeSpan.FromSeconds(8) },
            client,
            clock);

    private static async Task<List<MaterialRecordInfo>> ListAsync(AzureKeyVaultSecretsMaterialStore store, MaterialPartition partition)
    {
        List<MaterialRecordInfo> result = new();
        await foreach (MaterialRecordInfo info in store.ListAsync(partition, Ct))
        {
            result.Add(info);
        }

        return result;
    }

    private static void AssertNoSecretBytes(Exception ex, params byte[][] secrets)
    {
        string text = ex.ToString();
        foreach (byte[] secret in secrets)
        {
            Assert.DoesNotContain(Convert.ToBase64String(secret), text, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToHexString(secret), text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
