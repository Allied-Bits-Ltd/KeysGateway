using KeysGateway.Storage.Sqlite;
using KeysGateway.TestUtilities;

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
    public async Task A_purged_record_leaves_no_payload_bytes_in_the_database_file()
    {
        // Without secure_delete, purged records stayed in free pages (and backups).
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        byte[] payload = [.. Enumerable.Repeat((byte)0x5C, 3000)];
        MaterialRecordId id = MaterialRecordId.New();
        using (SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct))
        {
            await store.PutAsync(Part, id, new ProtectedRecord(1, payload), Ct);
            await store.ScheduleDeletionAsync(Part, id, DeletionMode.Purge, Ct);
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); // checkpoints the WAL into the database file
        byte[] file = await File.ReadAllBytesAsync(path, Ct);
        Assert.True(file.AsSpan().IndexOf(payload.AsSpan(0, 64)) < 0);
        Assert.False(File.Exists(path + "-wal") && (await File.ReadAllBytesAsync(path + "-wal", Ct)).AsSpan().IndexOf(payload.AsSpan(0, 64)) >= 0);
    }

    [Fact]
    public async Task A_purged_record_does_not_stay_in_the_write_ahead_log_while_the_store_is_open()
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        byte[] marker = Marker();
        MaterialRecordId id = MaterialRecordId.New();
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        await store.PutAsync(Part, id, new ProtectedRecord(1, marker), Ct);

        // The record was written (through the log; a test that clears the connection pools in parallel can checkpoint it
        // into the database file first, so either counts).
        Assert.True(await ContainsAsync(path + "-wal", marker) || await ContainsAsync(path, marker));

        await store.ScheduleDeletionAsync(Part, id, DeletionMode.Purge, Ct);

        // The store is still open: no pool clearing, no close-time checkpoint.
        Assert.False(await ContainsAsync(path + "-wal", marker));
        Assert.False(await ContainsAsync(path, marker));
    }

    [Fact]
    public async Task An_expired_record_does_not_stay_in_the_write_ahead_log_while_the_store_is_open()
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        byte[] marker = Marker();
        ManualTimeProvider time = new();
        MaterialRecordId id = MaterialRecordId.New();
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct, time);
        await store.PutAsync(Part, id, new ProtectedRecord(1, marker), Ct);
        Assert.NotNull(await store.ScheduleDeletionAsync(Part, id, DeletionMode.Window(7), Ct));
        Assert.True(await ContainsAsync(path + "-wal", marker) || await ContainsAsync(path, marker)); // as above

        time.Advance(TimeSpan.FromDays(8));
        Assert.Equal(1, await store.PurgeExpiredAsync(Ct));
        Assert.False(await ContainsAsync(path + "-wal", marker));
        Assert.False(await ContainsAsync(path, marker));
    }

    [Fact]
    public async Task A_new_database_file_is_created_owner_only_before_sqlite_opens_it()
    {
        // Stop the open before SQLite touches the file (a cancelled token fails the connection's open). Whatever exists
        // then was created by the store itself, with its final mode: no later chmod makes it owner-only.
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "m.db");
        using CancellationTokenSource cancelled = new();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, cancelled.Token));

        Assert.True(File.Exists(path));
        Assert.Equal(0, new FileInfo(path).Length);
        Assert.False(File.Exists(path + "-wal"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }

        string metadata = Path.Combine(dir, "meta.db");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = metadata }, cancelled.Token));
        Assert.True(File.Exists(metadata));
        Assert.Equal(0, new FileInfo(metadata).Length);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(metadata));
        }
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

    internal static byte[] Marker() => System.Text.Encoding.ASCII.GetBytes("kg-wal-marker-" + Guid.NewGuid().ToString("N"));

    /// <summary>Searches a file's raw bytes, while SQLite has it open.</summary>
    internal static async Task<bool> ContainsAsync(string path, byte[] marker)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        await using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using MemoryStream copy = new();
        await stream.CopyToAsync(copy, Ct);
        return copy.GetBuffer().AsSpan(0, (int)copy.Length).IndexOf(marker) >= 0;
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
