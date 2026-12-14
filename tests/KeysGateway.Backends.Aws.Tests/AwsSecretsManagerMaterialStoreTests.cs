using System.Security.Cryptography;

using Amazon.SecretsManager.Model;

using KeysGateway.Health;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Aws.Tests;

public sealed class AwsSecretsManagerMaterialStoreTests : IDisposable
{
    private static readonly MaterialPartition PartA = new(NamespaceId.Parse("pg-a"));
    private static readonly MaterialPartition PartB = new(NamespaceId.Parse("pg-b"));

    private readonly FakeSecretsManager fake = new();

    public void Dispose() => fake.Dispose();

    private static AwsSecretsManagerStoreOptions Options(string prefix = "kg-test", TimeSpan? timeout = null) => new()
    {
        Region = "eu-central-1",
        Prefix = prefix,
        OperationTimeout = timeout ?? TimeSpan.FromSeconds(8),
    };

    private AwsSecretsManagerMaterialStore Store(string prefix = "kg-test", TimeSpan? timeout = null) => new(Options(prefix, timeout), fake);

    private static ProtectedRecord Record(byte fill = 0xA5, int length = 300)
    {
        byte[] payload = new byte[length];
        payload.AsSpan().Fill(fill);
        return new ProtectedRecord(1, payload);
    }

    private static string Name(MaterialPartition part, MaterialRecordId id, string prefix = "kg-test") => $"{prefix}/{part.Namespace.Value}/{id.Value}";

    [Fact]
    public async Task Put_then_get_round_trips_bytes_and_format()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        ProtectedRecord record = Record();
        await store.PutAsync(PartA, id, record, TestContext.Current.CancellationToken);

        ProtectedRecord? read = await store.GetAsync(PartA, id, TestContext.Current.CancellationToken);
        Assert.NotNull(read);
        Assert.Equal(1, read.FormatVersion);
        Assert.Equal(record.Payload.ToArray(), read.Payload.ToArray());

        CreateSecretRequest create = Assert.Single(fake.Creates);
        Assert.Equal(Name(PartA, id), create.Name);
        Assert.Contains(create.Tags, t => t.Key == "kg:ns" && t.Value == "pg-a");
        Assert.Contains(create.Tags, t => t.Key == "kg:format" && t.Value == "1");
        Assert.InRange(create.ClientRequestToken.Length, 32, 64);
        Assert.DoesNotContain(Convert.ToHexString(record.Payload.Span[..16]), create.Description, StringComparison.OrdinalIgnoreCase);

        // The stored value is one format byte followed by the payload.
        byte[] raw = fake.RawValue(Name(PartA, id))!;
        Assert.Equal(1, raw[0]);
        Assert.Equal(record.Payload.Length + 1, raw.Length);
    }

    [Fact]
    public async Task Get_zeroes_the_sdk_buffer()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);
        _ = await store.GetAsync(PartA, id, TestContext.Current.CancellationToken);

        MemoryStream returned = Assert.Single(fake.ReturnedBinaries);
        Assert.True(returned.TryGetBuffer(out ArraySegment<byte> buffer));
        Assert.All(buffer, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task Request_token_is_deterministic_per_record()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id1 = MaterialRecordId.New();
        MaterialRecordId id2 = MaterialRecordId.New();
        await store.PutAsync(PartA, id1, Record(), TestContext.Current.CancellationToken);
        await store.PutAsync(PartA, id1, Record(), TestContext.Current.CancellationToken);
        await store.PutAsync(PartA, id2, Record(), TestContext.Current.CancellationToken);

        Assert.Equal(fake.Creates[0].ClientRequestToken, fake.Creates[1].ClientRequestToken);
        Assert.NotEqual(fake.Creates[0].ClientRequestToken, fake.Creates[2].ClientRequestToken);
    }

    [Fact]
    public async Task Retried_put_with_same_bytes_succeeds()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);
        Assert.Equal(1, fake.Count);
    }

    [Fact]
    public async Task Existing_secret_with_identical_bytes_is_accepted_after_read_back()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        ProtectedRecord record = Record();

        // Created by an earlier attempt with a different token (for example by another code path): ResourceExists, then compare.
        fake.Seed(Name(PartA, id), [1, .. record.Payload.ToArray()]);
        await store.PutAsync(PartA, id, record, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Conflicting_put_throws_conflict_and_never_overwrites()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(0x01), TestContext.Current.CancellationToken);

        StorageConflictException ex = await Assert.ThrowsAsync<StorageConflictException>(
            () => store.PutAsync(PartA, id, Record(0x02), TestContext.Current.CancellationToken));
        Assert.DoesNotContain("0202", ex.Message, StringComparison.Ordinal);

        ProtectedRecord? read = await store.GetAsync(PartA, id, TestContext.Current.CancellationToken);
        Assert.Equal(0x01, read!.Payload.Span[0]);
    }

    [Fact]
    public async Task Oversize_record_is_rejected_before_calling_aws()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        Assert.Equal(65535, store.Capabilities.MaxRecordSize);
        await Assert.ThrowsAsync<ArgumentException>(
            () => store.PutAsync(PartA, MaterialRecordId.New(), Record(length: 65536), TestContext.Current.CancellationToken));
        Assert.Empty(fake.Creates);

        // The largest payload fits the 64 KiB secret limit together with the format byte.
        await store.PutAsync(PartA, MaterialRecordId.New(), Record(length: 65535), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Get_missing_returns_null()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        Assert.Null(await store.GetAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Pending_deletion_hides_record_and_blocks_reuse_until_restored()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);

        DateTimeOffset? date = await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Window(10), TestContext.Current.CancellationToken);
        Assert.NotNull(date);
        Assert.Null(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken));
        // A record scheduled for deletion needs no destroyed mark: a retirement pass that lost its save can repeat it.
        await store.MarkDestroyedAsync(PartA, id, TestContext.Current.CancellationToken);

        // Scheduling again keeps the existing schedule.
        Assert.Null(await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Window(10), TestContext.Current.CancellationToken));

        Assert.True(await store.CancelDeletionAsync(PartA, id, TestContext.Current.CancellationToken));
        Assert.NotNull(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Cancel_deletion_of_missing_record_returns_false()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        Assert.False(await store.CancelDeletionAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Schedule_deletion_of_missing_record_returns_null()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        Assert.Null(await store.ScheduleDeletionAsync(PartA, MaterialRecordId.New(), DeletionMode.Window(7), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Purge_force_deletes_and_frees_the_name()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);

        Assert.NotNull(await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Purge, TestContext.Current.CancellationToken));
        DeleteSecretRequest delete = Assert.Single(fake.Deletes);
        Assert.True(delete.ForceDeleteWithoutRecovery);
        Assert.Null(delete.RecoveryWindowInDays);
        Assert.Null(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));
        Assert.False(await store.CancelDeletionAsync(PartA, id, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_purged_record_restored_before_the_deletion_completes_is_purged_again()
    {
        // The real service deletes asynchronously; RestoreSecret right after a forced deletion succeeds.
        fake.AsynchronousForceDelete = true;
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);

        Assert.NotNull(await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Purge, TestContext.Current.CancellationToken));
        Assert.True(fake.IsPendingDeletion(Name(PartA, id)));

        Assert.False(await store.CancelDeletionAsync(PartA, id, TestContext.Current.CancellationToken));
        Assert.Equal(2, fake.Deletes.Count(d => d.ForceDeleteWithoutRecovery == true));
        Assert.True(fake.IsPendingDeletion(Name(PartA, id)));
        Assert.Null(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_window_deleted_record_is_restored_by_cancel()
    {
        fake.AsynchronousForceDelete = true;
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        ProtectedRecord record = Record();
        await store.PutAsync(PartA, id, record, TestContext.Current.CancellationToken);

        Assert.NotNull(await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Window(7), TestContext.Current.CancellationToken));
        Assert.True(await store.CancelDeletionAsync(PartA, id, TestContext.Current.CancellationToken));
        Assert.Equal(record.Payload.ToArray(), (await store.GetAsync(PartA, id, TestContext.Current.CancellationToken))!.Payload.ToArray());
    }

    [Theory]
    [InlineData(0, 7)]
    [InlineData(3, 7)]
    [InlineData(7, 7)]
    [InlineData(15, 15)]
    [InlineData(30, 30)]
    [InlineData(90, 30)]
    public async Task Deletion_window_is_clamped_to_7_30_days(int requested, long expected)
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);

        await store.ScheduleDeletionAsync(PartA, id, DeletionMode.Window(requested), TestContext.Current.CancellationToken);
        DeleteSecretRequest delete = Assert.Single(fake.Deletes);
        Assert.Equal(expected, delete.RecoveryWindowInDays);
        Assert.NotEqual(true, delete.ForceDeleteWithoutRecovery);
    }

    [Fact]
    public async Task Invalid_deletion_mode_is_rejected()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        await Assert.ThrowsAsync<ArgumentException>(
            () => store.ScheduleDeletionAsync(PartA, MaterialRecordId.New(), default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task MarkDestroyed_is_visible_in_listing_and_pending_deletion_is_listed()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId live = MaterialRecordId.New();
        MaterialRecordId destroyed = MaterialRecordId.New();
        MaterialRecordId pending = MaterialRecordId.New();
        foreach (MaterialRecordId id in new[] { live, destroyed, pending })
        {
            await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);
        }

        await store.MarkDestroyedAsync(PartA, destroyed, TestContext.Current.CancellationToken);
        await store.ScheduleDeletionAsync(PartA, pending, DeletionMode.Window(7), TestContext.Current.CancellationToken);
        Assert.Contains(fake.TagsOf(Name(PartA, destroyed)), t => t.Key == "kg:destroyed" && t.Value == "true");

        List<MaterialRecordInfo> listed = await ToListAsync(store.ListAsync(PartA, TestContext.Current.CancellationToken));
        Assert.Equal(3, listed.Count); // page size 2: pagination is exercised
        Assert.False(listed.Single(i => i.Id == live).IsDestroyed);
        Assert.False(listed.Single(i => i.Id == live).IsPendingDeletion);
        Assert.NotNull(listed.Single(i => i.Id == live).CreatedOn);
        Assert.True(listed.Single(i => i.Id == destroyed).IsDestroyed);
        Assert.True(listed.Single(i => i.Id == pending).IsPendingDeletion);
    }

    [Fact]
    public async Task Destroyed_record_is_no_longer_served_and_staging_is_idempotent()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, Record(), TestContext.Current.CancellationToken);
        Assert.NotNull(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));

        await store.MarkDestroyedAsync(PartA, id, TestContext.Current.CancellationToken);
        await store.MarkDestroyedAsync(PartA, id, TestContext.Current.CancellationToken);

        // Metadata rolled back to before a Destroy must not reach the material.
        Assert.Null(await store.GetAsync(PartA, id, TestContext.Current.CancellationToken));
        Assert.Equal(1, fake.StageUpdates);
        Assert.NotNull(fake.RawValue(Name(PartA, id))); // the value itself is unchanged until deletion
        Assert.All(fake.ReturnedBinaries, b => Assert.All(b.GetBuffer(), x => Assert.Equal(0, x)));
    }

    [Fact]
    public async Task MarkDestroyed_on_missing_record_is_a_no_op()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        await store.MarkDestroyedAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Partitions_and_prefixes_are_isolated()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        using AwsSecretsManagerMaterialStore other = Store("kg-test-other");
        MaterialRecordId a = MaterialRecordId.New();
        MaterialRecordId b = MaterialRecordId.New();
        MaterialRecordId c = MaterialRecordId.New();
        await store.PutAsync(PartA, a, Record(), TestContext.Current.CancellationToken);
        await store.PutAsync(PartB, b, Record(), TestContext.Current.CancellationToken);
        await other.PutAsync(PartA, c, Record(), TestContext.Current.CancellationToken);

        // Foreign secrets under the namespace prefix that are not record ids are skipped.
        fake.Seed("kg-test/pg-a/not-a-record-id", [1, 2, 3]);
        fake.Seed("kg-test/pg-a/" + MaterialRecordId.New().Value + "/nested", [1, 2, 3]);
        fake.Seed("kg-test/pg-ab/" + MaterialRecordId.New().Value, [1, 2, 3]);

        Assert.Null(await store.GetAsync(PartB, a, TestContext.Current.CancellationToken));
        Assert.Null(await other.GetAsync(PartA, a, TestContext.Current.CancellationToken));
        Assert.Null(await store.GetAsync(PartA, c, TestContext.Current.CancellationToken));

        List<MaterialRecordInfo> listedA = await ToListAsync(store.ListAsync(PartA, TestContext.Current.CancellationToken));
        Assert.Equal([a], listedA.Select(i => i.Id));
        List<MaterialRecordInfo> listedB = await ToListAsync(store.ListAsync(PartB, TestContext.Current.CancellationToken));
        Assert.Equal([b], listedB.Select(i => i.Id));
        List<MaterialRecordInfo> listedOther = await ToListAsync(other.ListAsync(PartA, TestContext.Current.CancellationToken));
        Assert.Equal([c], listedOther.Select(i => i.Id));
    }

    [Theory]
    [InlineData("")]
    [InlineData("/kg")]
    [InlineData("kg/")]
    [InlineData("kg//x")]
    [InlineData("kg x")]
    [InlineData("kg*")]
    [InlineData("kgé")]
    public void Invalid_prefix_is_rejected(string prefix)
    {
        Assert.False(AwsSecretsManagerMaterialStore.IsValidPrefix(prefix));
        Assert.Throws<ArgumentException>(() => new AwsSecretsManagerMaterialStore(Options(prefix), fake));
    }

    [Theory]
    [InlineData("keysgateway")]
    [InlineData("prod/kg")]
    [InlineData("a_b+c=d.e@f-g")]
    public void Valid_prefix_is_accepted(string prefix)
    {
        Assert.True(AwsSecretsManagerMaterialStore.IsValidPrefix(prefix));
        using AwsSecretsManagerMaterialStore store = new(Options(prefix), fake);
    }

    [Fact]
    public void Capabilities_match_secrets_manager()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialStoreCapabilities caps = store.Capabilities;
        Assert.Equal("aws-secrets-manager", caps.ProviderName);
        Assert.Equal(7, caps.MinDeletionWindowDays);
        Assert.Equal(30, caps.MaxDeletionWindowDays);
        Assert.True(caps.SupportsPurge);
        Assert.True(caps.IsDurableReplicated);
    }

    [Fact]
    public async Task Throttling_maps_to_storage_unavailable()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        fake.NextFailure = FakeSecretsManager.Throttling();
        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.GetAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
        Assert.Contains("throttled", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Service_error_maps_to_storage_unavailable()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        fake.NextFailure = FakeSecretsManager.ServiceError();
        await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.PutAsync(PartA, MaterialRecordId.New(), Record(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Network_failure_maps_to_storage_unavailable()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        fake.NextFailure = new HttpRequestException("connection refused");
        await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.GetAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Access_denied_maps_to_storage_unavailable_with_clear_message()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        fake.NextFailure = FakeSecretsManager.AccessDenied();
        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.GetAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
        Assert.Contains("IAM", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Operation_timeout_maps_to_storage_unavailable()
    {
        using AwsSecretsManagerMaterialStore store = Store(timeout: TimeSpan.FromMilliseconds(100));
        fake.Delay = TimeSpan.FromSeconds(30);
        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.GetAsync(PartA, MaterialRecordId.New(), TestContext.Current.CancellationToken));
        Assert.Contains("timeout", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Caller_cancellation_propagates_as_cancellation()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        fake.Delay = TimeSpan.FromSeconds(30);
        using CancellationTokenSource cts = new(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.GetAsync(PartA, MaterialRecordId.New(), cts.Token));
    }

    [Fact]
    public async Task Health_is_healthy_degraded_or_unsafe()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        BackendHealth healthy = await store.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Healthy, healthy.Status);
        Assert.Empty(healthy.Problems);

        fake.NextFailure = FakeSecretsManager.Throttling();
        BackendHealth degraded = await store.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Degraded, degraded.Status);
        Assert.NotEmpty(degraded.Problems);

        fake.NextFailure = FakeSecretsManager.AccessDenied();
        BackendHealth denied = await store.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, denied.Status); // the store's checks cannot run
    }

    [Fact]
    public async Task Secret_without_binary_value_is_returned_as_unknown_format()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        MaterialRecordId id = MaterialRecordId.New();
        fake.Seed(Name(PartA, id), []);
        ProtectedRecord? read = await store.GetAsync(PartA, id, TestContext.Current.CancellationToken);
        Assert.NotNull(read);
        Assert.Equal(0, read.FormatVersion);
    }

    [Fact]
    public async Task Error_messages_never_contain_payload_bytes()
    {
        using AwsSecretsManagerMaterialStore store = Store();
        byte[] payload = RandomNumberGenerator.GetBytes(64);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(PartA, id, new ProtectedRecord(1, payload), TestContext.Current.CancellationToken);

        List<Exception> errors = [];
        errors.Add(await Assert.ThrowsAsync<StorageConflictException>(
            () => store.PutAsync(PartA, id, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(64)), TestContext.Current.CancellationToken)));
        fake.NextFailure = FakeSecretsManager.Throttling();
        errors.Add(await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.PutAsync(PartA, MaterialRecordId.New(), new ProtectedRecord(1, payload), TestContext.Current.CancellationToken)));

        string hex = Convert.ToHexString(payload.AsSpan(0, 8));
        string b64 = Convert.ToBase64String(payload.AsSpan(0, 12));
        foreach (Exception error in errors)
        {
            for (Exception? e = error; e is not null; e = e.InnerException)
            {
                Assert.DoesNotContain(hex, e.Message, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(b64, e.Message, StringComparison.Ordinal);
            }
        }
    }

    private static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> source)
    {
        List<T> list = [];
        await foreach (T item in source)
        {
            list.Add(item);
        }

        return list;
    }
}
