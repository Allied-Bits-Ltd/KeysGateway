using System.Security.Cryptography;

using KeysGateway.Health;
using KeysGateway.Storage;

namespace KeysGateway.Tests.Conformance;

/// <summary>
/// Behaviour every <see cref="IMaterialStore"/> must show, checked through the public interface only. Each store
/// (in-memory, SQLite, and the cloud stores against their emulators or real services) derives from this class.
/// Every test uses its own random partition, so runs against a long-lived emulator do not interfere.
/// </summary>
public abstract class MaterialStoreConformanceTests : IAsyncLifetime
{
    private readonly List<MaterialRecordId> created = [];
    private IMaterialStore? store;

    /// <summary>Gets the partition of the current test.</summary>
    protected MaterialPartition Partition { get; } = new(NamespaceId.Parse("cf" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))));

    /// <summary>Gets the store under test.</summary>
    protected IMaterialStore Store => store ?? throw new InvalidOperationException("The store is not open.");

    /// <summary>Gets why the tests cannot run here (for example, the emulator is not configured), or null.</summary>
    protected virtual string? SkipReason => null;

    /// <summary>
    /// Gets a value indicating whether listings lag behind writes (eventually consistent cloud listings): a new or
    /// changed record can take a while to appear as such, and a purged one to disappear. Listing checks then poll.
    /// </summary>
    protected virtual bool ListingIsEventuallyConsistent => false;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        if (SkipReason is null)
        {
            store = await CreateStoreAsync(Ct);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (store is not null)
        {
            foreach (MaterialRecordId id in created)
            {
                try
                {
                    _ = await store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, CancellationToken.None);
                }
                catch (Exception ex) when (ex is StorageConflictException or StorageUnavailableException)
                {
                    // Best-effort cleanup only.
                }
            }

            switch (store)
            {
                case IAsyncDisposable asyncDisposable:
                    await asyncDisposable.DisposeAsync();
                    break;
                case IDisposable disposable:
                    disposable.Dispose();
                    break;
            }
        }

        await DisposeResourcesAsync();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task Put_then_get_returns_the_same_record()
    {
        SkipIfNeeded();
        MaterialRecordId id = NewId();
        byte[] payload = RandomNumberGenerator.GetBytes(300);
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);

        ProtectedRecord? read = await Store.GetAsync(Partition, id, Ct);
        Assert.NotNull(read);
        Assert.Equal(1, read.FormatVersion);
        Assert.Equal(payload, read.Payload.ToArray());
    }

    [Fact]
    public async Task Identical_put_is_a_retry_and_different_content_conflicts()
    {
        SkipIfNeeded();
        MaterialRecordId id = NewId();
        byte[] payload = RandomNumberGenerator.GetBytes(64);
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);

        await Assert.ThrowsAsync<StorageConflictException>(
            () => Store.PutAsync(Partition, id, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(64)), Ct));
        Assert.Equal(payload, (await Store.GetAsync(Partition, id, Ct))!.Payload.ToArray());
    }

    [Fact]
    public async Task Missing_records_are_reported_as_missing()
    {
        SkipIfNeeded();
        Assert.Null(await Store.GetAsync(Partition, MaterialRecordId.New(), Ct));
        Assert.False(await Store.CancelDeletionAsync(Partition, MaterialRecordId.New(), Ct));
    }

    [Fact]
    public async Task Partitions_are_isolated()
    {
        SkipIfNeeded();
        MaterialRecordId id = NewId();
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(32)), Ct);

        MaterialPartition other = new(NamespaceId.Parse("cf" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))));
        Assert.Null(await Store.GetAsync(other, id, Ct));
        Assert.DoesNotContain(await ListAsync(other), r => r.Id == id);
    }

    [Fact]
    public async Task Window_deletion_hides_the_record_and_cancel_restores_it()
    {
        SkipIfNeeded();
        MaterialRecordId id = NewId();
        byte[] payload = RandomNumberGenerator.GetBytes(48);
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, payload), Ct);

        DateTimeOffset before = DateTimeOffset.UtcNow.AddMinutes(-5);
        DateTimeOffset? deletionDate = await Store.ScheduleDeletionAsync(Partition, id, DeletionMode.Window(7), Ct);
        Assert.NotNull(deletionDate);
        Assert.True(deletionDate > before, "the deletion date must not be in the past");
        Assert.Null(await Store.GetAsync(Partition, id, Ct));
        Assert.Contains(await ListUntilAsync(Partition, r => r.Id == id && r.IsPendingDeletion), r => r.Id == id && r.IsPendingDeletion);

        Assert.True(await Store.CancelDeletionAsync(Partition, id, Ct));
        Assert.Equal(payload, (await Store.GetAsync(Partition, id, Ct))!.Payload.ToArray());
    }

    [Fact]
    public async Task Destroyed_records_are_never_served_but_stay_listed()
    {
        SkipIfNeeded();
        MaterialRecordId id = NewId();
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(32)), Ct);

        await Store.MarkDestroyedAsync(Partition, id, Ct);
        await Store.MarkDestroyedAsync(Partition, id, Ct); // idempotent

        Assert.Null(await Store.GetAsync(Partition, id, Ct));
        Assert.Contains(await ListUntilAsync(Partition, r => r.Id == id && r.IsDestroyed), r => r.Id == id && r.IsDestroyed);
    }

    [Fact]
    public async Task Purge_removes_the_record()
    {
        SkipIfNeeded();
        Assert.True(Store.Capabilities.SupportsPurge);
        MaterialRecordId id = NewId();
        await Store.PutAsync(Partition, id, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(32)), Ct);

        _ = await Store.ScheduleDeletionAsync(Partition, id, DeletionMode.Purge, Ct);

        Assert.Null(await Store.GetAsync(Partition, id, Ct));
        Assert.False(await Store.CancelDeletionAsync(Partition, id, Ct));
        if (!ListingIsEventuallyConsistent)
        {
            Assert.DoesNotContain(await ListAsync(Partition), r => r.Id == id);
        }
    }

    [Fact]
    public async Task Listing_returns_the_partition_records()
    {
        SkipIfNeeded();
        MaterialRecordId a = NewId(), b = NewId();
        await Store.PutAsync(Partition, a, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(16)), Ct);
        await Store.PutAsync(Partition, b, new ProtectedRecord(1, RandomNumberGenerator.GetBytes(16)), Ct);

        List<MaterialRecordInfo> listed = await ListUntilAsync(Partition, r => r.Id == a, r => r.Id == b);
        Assert.Contains(listed, r => r.Id == a && !r.IsDestroyed && !r.IsPendingDeletion);
        Assert.Contains(listed, r => r.Id == b && !r.IsDestroyed && !r.IsPendingDeletion);
    }

    [Fact]
    public async Task Health_check_reports_healthy()
    {
        SkipIfNeeded();
        if (Store is IBackendHealthCheck health)
        {
            BackendHealth result = await health.CheckHealthAsync(Ct);
            Assert.True(result.Status == BackendHealthStatus.Healthy, $"{result.Status}: {string.Join("; ", result.Problems)}");
        }
    }

    /// <summary>Opens the store under test.</summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The store.</returns>
    protected abstract Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken);

    /// <summary>Releases what <see cref="CreateStoreAsync"/> set up besides the store (after the store is disposed).</summary>
    /// <returns>A task.</returns>
    protected virtual ValueTask DisposeResourcesAsync() => ValueTask.CompletedTask;

    private MaterialRecordId NewId()
    {
        MaterialRecordId id = MaterialRecordId.New();
        created.Add(id);
        return id;
    }

    private void SkipIfNeeded()
    {
        if (SkipReason is { } reason)
        {
            Assert.Skip(reason);
        }
    }

    // Lists the partition; with an eventually consistent listing, repeats for up to a minute until every condition
    // matches some record.
    private async Task<List<MaterialRecordInfo>> ListUntilAsync(MaterialPartition partition, params Func<MaterialRecordInfo, bool>[] conditions)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddMinutes(1);
        while (true)
        {
            List<MaterialRecordInfo> listed = await ListAsync(partition);
            if (!ListingIsEventuallyConsistent || conditions.All(listed.Any) || DateTimeOffset.UtcNow > deadline)
            {
                return listed;
            }

            await Task.Delay(TimeSpan.FromSeconds(2), Ct);
        }
    }

    private async Task<List<MaterialRecordInfo>> ListAsync(MaterialPartition partition)
    {
        List<MaterialRecordInfo> result = [];
        await foreach (MaterialRecordInfo info in Store.ListAsync(partition, Ct))
        {
            result.Add(info);
        }

        return result;
    }
}
