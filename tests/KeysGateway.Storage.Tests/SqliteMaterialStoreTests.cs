using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Storage.Tests;

public sealed class SqliteMaterialStoreTests : IDisposable
{
    private static readonly MaterialPartition Part = new(NamespaceId.Parse("pg-a"));
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-mat-" + Guid.NewGuid().ToString("N"));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Records_persist_across_reopen_and_are_create_once()
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        MaterialRecordId id = MaterialRecordId.New();
        using (SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct))
        {
            await store.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct);
            await store.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct); // idempotent retry
            await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(Part, id, new ProtectedRecord(1, new byte[] { 9 }), Ct));
        }

        using SqliteMaterialStore reopened = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        Assert.Equal(new byte[] { 1, 2, 3 }, (await reopened.GetAsync(Part, id, Ct))!.Payload.ToArray());
        Assert.Null(await reopened.GetAsync(new MaterialPartition(NamespaceId.Parse("other")), id, Ct));
    }

    [Fact]
    public async Task A_locked_database_is_reported_after_the_configured_busy_timeout()
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 100 }, Ct);
        await using Microsoft.Data.Sqlite.SqliteConnection holder = new($"Data Source={path};Pooling=False");
        await holder.OpenAsync(Ct);
        await using (Microsoft.Data.Sqlite.SqliteCommand begin = holder.CreateCommand())
        {
            begin.CommandText = "BEGIN IMMEDIATE;"; // another writer holds the write lock
            await begin.ExecuteNonQueryAsync(Ct);
        }

        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.PutAsync(Part, MaterialRecordId.New(), new ProtectedRecord(1, new byte[] { 1 }), Ct));
        TimeSpan waited = System.Diagnostics.Stopwatch.GetElapsedTime(start);

        // The provider retries for its command timeout (at least 1 s); with the old fixed 5000 ms busy timeout the
        // first attempt alone took 5 s.
        Assert.True(waited < TimeSpan.FromSeconds(4), $"waited {waited}");
    }

    [Fact]
    public async Task A_negative_busy_timeout_is_refused()
    {
        Directory.CreateDirectory(dir);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = Path.Combine(dir, "m.db"), BusyTimeoutMilliseconds = -1 }, Ct));
    }

    [Fact]
    public async Task Deletion_window_hides_cancel_restores_purge_removes_and_backup_works()
    {
        Directory.CreateDirectory(dir);
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = Path.Combine(dir, "m.db") }, Ct);
        MaterialRecordId a = MaterialRecordId.New(), b = MaterialRecordId.New();
        await store.PutAsync(Part, a, new ProtectedRecord(1, new byte[] { 1 }), Ct);
        await store.PutAsync(Part, b, new ProtectedRecord(1, new byte[] { 2 }), Ct);
        Assert.NotNull(await store.ScheduleDeletionAsync(Part, a, DeletionMode.Window(30), Ct));
        Assert.Null(await store.GetAsync(Part, a, Ct));
        Assert.True(await store.CancelDeletionAsync(Part, a, Ct));
        Assert.NotNull(await store.GetAsync(Part, a, Ct));
        await store.MarkDestroyedAsync(Part, a, Ct);
        Assert.Null(await store.GetAsync(Part, a, Ct)); // destroyed material is never served
        await store.ScheduleDeletionAsync(Part, b, DeletionMode.Purge, Ct);
        List<MaterialRecordInfo> listed = [];
        await foreach (MaterialRecordInfo info in store.ListAsync(Part, Ct))
        {
            listed.Add(info);
        }

        Assert.True(Assert.Single(listed).IsDestroyed);
        string backup = Path.Combine(dir, "backup.db");
        await store.BackupToAsync(backup, Ct);
        using SqliteMaterialStore restored = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = backup }, Ct);
        List<MaterialRecordInfo> restoredList = [];
        await foreach (MaterialRecordInfo info in restored.ListAsync(Part, Ct))
        {
            restoredList.Add(info);
        }

        Assert.True(Assert.Single(restoredList).IsDestroyed);
        Assert.False(store.Capabilities.IsDurableReplicated);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best effort
        }
    }
}
