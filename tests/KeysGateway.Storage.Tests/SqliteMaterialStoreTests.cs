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
