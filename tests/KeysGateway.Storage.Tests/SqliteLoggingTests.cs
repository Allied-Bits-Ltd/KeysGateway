using System.Text;

using KeysGateway.Storage.Sqlite;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Storage.Tests;

public sealed class SqliteLoggingTests : IDisposable
{
    private const string BodySecret = "body-secret-3f9c1a";
    private const string IndexSecret = "index-value-7d2e4b";
    private const string PayloadSecret = "payload-secret-a81c55";

    private static readonly MetaPartition Partition = new(NamespaceId.Parse("ns-log"));
    private static readonly MaterialPartition MaterialPart = new(NamespaceId.Parse("ns-log"));

    private readonly string directory = Path.Combine(Path.GetTempPath(), "kg-storage-log-tests", Guid.NewGuid().ToString("N"));
    private readonly CollectingLoggerFactory logs = new();

    public SqliteLoggingTests() => Directory.CreateDirectory(directory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Metadata_operations_are_traced_by_statement_without_bodies_or_index_values()
    {
        ILogger logger = logs.CreateLogger("metadata");
        using SqliteMetadataStore store = await SqliteMetadataStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = Path.Combine(directory, "meta.db"), Logger = logger }, Ct);
        MetaKey key = new(Partition, "obj:logged");

        ETag v1 = (await store.TryInsertAsync(key, Doc(BodySecret), Ct)).GetValueOrDefault();
        Assert.Null(await store.TryInsertAsync(key, Doc(BodySecret), Ct));
        Assert.NotNull(await store.GetAsync(key, Ct));
        Assert.Null(await store.GetAsync(new MetaKey(Partition, "obj:missing"), Ct));
        ETag? v2 = await store.TryReplaceAsync(key, Doc(BodySecret + "-2"), v1, Ct);
        Assert.NotNull(v2);
        Assert.Null(await store.TryReplaceAsync(key, Doc(BodySecret + "-3"), v1, Ct));
        MetaFilter filter = new("obj:", new Dictionary<string, string>(StringComparer.Ordinal) { ["kind"] = IndexSecret });
        int found = 0;
        await foreach (MetaEntry entry in store.QueryAsync(Partition, filter, new MetaPage(null, 10), Ct))
        {
            found++;
        }

        Assert.Equal(1, found);
        string path = Path.Combine(directory, "meta.bak");
        await store.BackupToAsync(path, Ct);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        int[] expected = [7100, 7101, 7102, 7110, 7111, 7112, 7113, 7114, 7115, 7116, 7117, 7200, 7201, 7202, 7203];
        foreach (int id in expected)
        {
            Assert.Contains(entries, e => e.EventId == id);
        }

        Assert.Contains(entries, e => e.EventId == 7116 && e.Level == LogLevel.Trace && e.Message.Contains("[kind]", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 7112 && e.Message.Contains("ns-log/obj:logged", StringComparison.Ordinal));
        AssertNoSecrets(entries);
    }

    [Fact]
    public async Task Material_operations_are_logged_without_payloads()
    {
        ILogger logger = logs.CreateLogger("material");
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = Path.Combine(directory, "material.db"), Logger = logger }, Ct);
        MaterialRecordId a = MaterialRecordId.New();
        MaterialRecordId b = MaterialRecordId.New();
        ProtectedRecord record = new(1, Encoding.ASCII.GetBytes(PayloadSecret));

        await store.PutAsync(MaterialPart, a, record, Ct);
        await store.PutAsync(MaterialPart, a, record, Ct); // idempotent retry
        await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(MaterialPart, a, new ProtectedRecord(1, new byte[] { 1 }), Ct));
        await store.PutAsync(MaterialPart, b, record, Ct);
        Assert.NotNull(await store.GetAsync(MaterialPart, a, Ct));
        Assert.NotNull(await store.ScheduleDeletionAsync(MaterialPart, a, DeletionMode.Window(30), Ct));
        Assert.Null(await store.ScheduleDeletionAsync(MaterialPart, a, DeletionMode.Window(30), Ct));
        Assert.Null(await store.GetAsync(MaterialPart, a, Ct));
        Assert.True(await store.CancelDeletionAsync(MaterialPart, a, Ct));
        await store.MarkDestroyedAsync(MaterialPart, a, Ct);
        await store.ScheduleDeletionAsync(MaterialPart, b, DeletionMode.Purge, Ct);
        await foreach (MaterialRecordInfo info in store.ListAsync(MaterialPart, Ct))
        {
            Assert.Equal(a, info.Id);
        }

        Assert.Equal(0, await store.PurgeExpiredAsync(Ct));
        await store.BackupToAsync(Path.Combine(directory, "material.bak"), Ct);
        Assert.Equal(Health.BackendHealthStatus.Healthy, (await store.CheckHealthAsync(Ct)).Status);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        int[] expected = [7200, 7201, 7202, 7203, 7206, 7207, 7208, 7209, 7210, 7211, 7212, 7220, 7221, 7222, 7223];
        foreach (int id in expected)
        {
            Assert.Contains(entries, e => e.EventId == id);
        }

        Assert.Contains(entries, e => e.EventId == 7221 && e.Message.Contains("pending-deletion", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 7220 && e.Message.Contains(PayloadSecret.Length + " bytes", StringComparison.Ordinal));
        AssertNoSecrets(entries);
    }

    [Fact]
    public async Task A_busy_material_database_is_logged_with_the_statement_and_busy_timeout()
    {
        ILogger logger = logs.CreateLogger("material");
        string path = Path.Combine(directory, "busy-material.db");
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 100, Logger = logger }, Ct);
        await using Microsoft.Data.Sqlite.SqliteConnection holder = await HoldWriteLockAsync(path);

        await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.PutAsync(MaterialPart, MaterialRecordId.New(), new ProtectedRecord(1, Encoding.ASCII.GetBytes(PayloadSecret)), Ct));

        CollectingLoggerFactory.LogEntry busy = Assert.Single(logs.Entries, e => e.EventId == 7205);
        Assert.Equal(LogLevel.Debug, busy.Level);
        Assert.Contains("busy-material.db stayed busy or locked during insert (SQLite error 5)", busy.Message, StringComparison.Ordinal);
        Assert.Contains("busy timeout of 100 ms", busy.Message, StringComparison.Ordinal);
        AssertNoSecrets(logs.Entries);
    }

    [Fact]
    public async Task A_busy_metadata_database_is_logged_with_the_statement_and_namespace()
    {
        ILogger logger = logs.CreateLogger("metadata");
        string path = Path.Combine(directory, "busy-meta.db");
        using SqliteMetadataStore store = await SqliteMetadataStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 100, Logger = logger }, Ct);
        await using Microsoft.Data.Sqlite.SqliteConnection holder = await HoldWriteLockAsync(path);

        await Assert.ThrowsAsync<StorageUnavailableException>(
            () => store.TryInsertAsync(new MetaKey(Partition, "obj:busy"), Doc(BodySecret), Ct));

        CollectingLoggerFactory.LogEntry busy = Assert.Single(logs.Entries, e => e.EventId == 7103);
        Assert.Equal(LogLevel.Debug, busy.Level);
        Assert.Contains("busy or locked during insert in namespace ns-log", busy.Message, StringComparison.Ordinal);
        Assert.Contains("(SqliteException, error ", busy.Message, StringComparison.Ordinal);
        AssertNoSecrets(logs.Entries);
    }

    [Fact]
    public async Task A_backup_of_an_exclusively_locked_database_is_logged_as_busy()
    {
        ILogger logger = logs.CreateLogger("metadata");
        string path = Path.Combine(directory, "busy-backup.db");
        using SqliteMetadataStore store = await SqliteMetadataStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 100, Logger = logger }, Ct);
        await store.TryInsertAsync(new MetaKey(Partition, "obj:a"), Doc(BodySecret), Ct);

        // A WAL database does not block readers on a writer, so the holder takes an exclusive lock. Idle pooled
        // connections keep a shared lock on a WAL database, so they are closed first.
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        await using Microsoft.Data.Sqlite.SqliteConnection holder = await HoldWriteLockAsync(path, exclusive: true);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => store.BackupToAsync(Path.Combine(directory, "busy-backup.bak"), Ct));

        CollectingLoggerFactory.LogEntry busy = Assert.Single(logs.Entries, e => e.EventId == 7205);
        Assert.Equal(LogLevel.Debug, busy.Level);
        Assert.Contains("busy-backup.db stayed busy or locked during backup (SQLite error 5)", busy.Message, StringComparison.Ordinal);
        AssertNoSecrets(logs.Entries);
    }

    public void Dispose()
    {
        logs.Dispose();
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: pooled connections may still hold the file briefly.
        }
    }

    /// <summary>Opens a second connection that holds the write lock of <paramref name="path"/>, as another writer would.</summary>
    private static async Task<Microsoft.Data.Sqlite.SqliteConnection> HoldWriteLockAsync(string path, bool exclusive = false)
    {
        // A short command timeout: if the lock cannot be taken the test fails at once instead of waiting 30 s.
        Microsoft.Data.Sqlite.SqliteConnection holder = new($"Data Source={path};Pooling=False;Default Timeout=2");
        await holder.OpenAsync(Ct);
        await using Microsoft.Data.Sqlite.SqliteCommand command = holder.CreateCommand();
        if (exclusive)
        {
            command.CommandText = "PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS lock_holder (x INTEGER);";
        }
        else
        {
            command.CommandText = "BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS lock_holder (x INTEGER);"; // the write takes the lock
        }

        await command.ExecuteNonQueryAsync(Ct);

        // Prove the lock is held: a statement on the holder itself would fail if it were not.
        await using Microsoft.Data.Sqlite.SqliteCommand check = holder.CreateCommand();
        check.CommandText = "SELECT count(*) FROM lock_holder;";
        await check.ExecuteScalarAsync(Ct);
        return holder;
    }

    private static MetaDocument Doc(string body)
        => new(Encoding.UTF8.GetBytes(body), new Dictionary<string, string>(StringComparer.Ordinal) { ["kind"] = IndexSecret });

    private static void AssertNoSecrets(IReadOnlyList<CollectingLoggerFactory.LogEntry> entries)
    {
        string payloadBase64 = Convert.ToBase64String(Encoding.ASCII.GetBytes(PayloadSecret));
        foreach (CollectingLoggerFactory.LogEntry entry in entries)
        {
            Assert.DoesNotContain(BodySecret, entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(IndexSecret, entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(PayloadSecret, entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(payloadBase64, entry.Message, StringComparison.Ordinal);
        }
    }
}
