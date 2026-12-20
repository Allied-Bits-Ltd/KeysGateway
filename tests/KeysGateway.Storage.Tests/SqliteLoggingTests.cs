using System.Text;

using KeysGateway.Storage.Sqlite;
using KeysGateway.TestUtilities;

using Microsoft.Data.Sqlite;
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
    public async Task Backup_records_are_traced_by_statement_and_path()
    {
        ILogger logger = logs.CreateLogger("material");
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = Path.Combine(directory, "records.db"), Logger = logger }, Ct);
        string older = Path.Combine(directory, "material-local-20261130T100000Z.db");
        string newer = Path.Combine(directory, "material-local-20261130T110000Z.db");
        DateTimeOffset at = new(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        await store.RecordBackupAsync(older, at, Ct);
        await store.RecordBackupAsync(newer, at.AddHours(1), Ct);
        Assert.Equal([newer, older], (await store.ListBackupsAsync(Ct)).Select(r => r.Path));
        await store.ForgetBackupAsync(older, Ct);
        Assert.Equal(newer, Assert.Single(await store.ListBackupsAsync(Ct)).Path);

        Assert.Contains(logs.Entries, e => e.EventId == 7226 && e.Level == LogLevel.Trace && e.Message.Contains("record backup record " + older, StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 7226 && e.Message.Contains("forget backup record " + older + ": 1 rows", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 7227 && e.Message.Contains("2 records", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Backups_are_listed_in_the_order_they_were_recorded_whatever_their_time()
    {
        // A clock that once ran ahead dated a backup in the future. Ordered by time it would stay the newest, and every
        // later backup would be the first that retention deletes.
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = Path.Combine(directory, "order.db") }, Ct);
        DateTimeOffset now = new(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        string ahead = Path.Combine(directory, "material-local-20271130T100000Z.db");
        string next = Path.Combine(directory, "material-local-20261130T110000Z.db");
        string last = Path.Combine(directory, "material-local-20261130T120000Z.db");
        await store.RecordBackupAsync(ahead, now.AddYears(1), Ct);
        await store.RecordBackupAsync(next, now.AddHours(1), Ct);
        await store.RecordBackupAsync(last, now.AddHours(2), Ct);

        IReadOnlyList<SqliteBackupRecord> listed = await store.ListBackupsAsync(Ct);
        Assert.Equal([last, next, ahead], listed.Select(r => r.Path));
        Assert.Equal([3L, 2L, 1L], listed.Select(r => r.Sequence));
    }

    [Fact]
    public async Task Backup_records_of_an_earlier_database_get_a_sequence_and_stay_older_than_new_ones()
    {
        // A database written before the records had a sequence number: the column is added when the store opens.
        string path = Path.Combine(directory, "earlier.db");
        string old = Path.Combine(directory, "material-local-20991231T235959Z.db");
        await using (SqliteConnection earlier = new(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString()))
        {
            await earlier.OpenAsync(Ct);
            await using SqliteCommand create = earlier.CreateCommand();
            create.CommandText = "CREATE TABLE kg_backup (path TEXT NOT NULL COLLATE BINARY PRIMARY KEY, created INTEGER NOT NULL) WITHOUT ROWID;"
                + "INSERT INTO kg_backup (path, created) VALUES ($path, 4102444799);";
            create.Parameters.AddWithValue("$path", old);
            await create.ExecuteNonQueryAsync(Ct);
        }

        ILogger logger = logs.CreateLogger("material");
        using (SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path, Logger = logger }, Ct))
        {
            string fresh = Path.Combine(directory, "material-local-20261130T100000Z.db");
            await store.RecordBackupAsync(fresh, new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero), Ct);
            Assert.Equal([fresh, old], (await store.ListBackupsAsync(Ct)).Select(r => r.Path));
        }

        CollectingLoggerFactory.LogEntry upgraded = Assert.Single(logs.Entries, e => e.EventId == 7228);
        Assert.Equal(LogLevel.Debug, upgraded.Level);
        Assert.Contains(path, upgraded.Message, StringComparison.Ordinal);
        Assert.Contains("the 1 backups", upgraded.Message, StringComparison.Ordinal);

        // Opened again, the column is there: no second upgrade.
        using (SqliteMaterialStore again = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path, Logger = logger }, Ct))
        {
            Assert.Equal(2, (await again.ListBackupsAsync(Ct)).Count);
        }

        Assert.Single(logs.Entries, e => e.EventId == 7228);
    }

    [Fact]
    public async Task Two_processes_upgrading_an_earlier_database_at_once_add_the_sequence_only_once()
    {
        // An earlier database (no sequence column), already in WAL mode like every database the store wrote.
        string path = Path.Combine(directory, "concurrent.db");
        string connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString();
        await using (SqliteConnection earlier = new(connectionString))
        {
            await earlier.OpenAsync(Ct);
            await using SqliteCommand create = earlier.CreateCommand();
            create.CommandText = "PRAGMA journal_mode=WAL;"
                + "CREATE TABLE kg_material (ns TEXT NOT NULL COLLATE BINARY, id TEXT NOT NULL COLLATE BINARY, format INTEGER NOT NULL, payload BLOB NOT NULL, created INTEGER NOT NULL, destroyed INTEGER NOT NULL DEFAULT 0, delete_after INTEGER NULL, PRIMARY KEY (ns, id)) WITHOUT ROWID;"
                + "CREATE TABLE kg_backup (path TEXT NOT NULL COLLATE BINARY PRIMARY KEY, created INTEGER NOT NULL) WITHOUT ROWID;";
            await create.ExecuteNonQueryAsync(Ct);
        }

        // The other process is in the middle of its upgrade: it holds the write lock and has added the column, not yet
        // committed. This store reads the committed schema (no column), then waits for the lock.
        await using SqliteConnection other = new(connectionString);
        await other.OpenAsync(Ct);
        SqliteTransaction upgrade = (SqliteTransaction)await other.BeginTransactionAsync(Ct);
        await using (SqliteCommand add = other.CreateCommand())
        {
            add.Transaction = upgrade;
            add.CommandText = "ALTER TABLE kg_backup ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;";
            await add.ExecuteNonQueryAsync(Ct);
        }

        ILogger logger = logs.CreateLogger("material");
        Task<SqliteMaterialStore> opening = Task.Run(
            () => SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 30_000, Logger = logger }, Ct),
            Ct);
        await Task.Delay(TimeSpan.FromSeconds(1), Ct);
        Assert.False(opening.IsCompleted);
        await upgrade.CommitAsync(Ct);
        await upgrade.DisposeAsync();

        // The store sees the column under the lock and does not add it again ("duplicate column name" before).
        using SqliteMaterialStore store = await opening.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        string fresh = Path.Combine(directory, "material-local-20261130T100000Z.db");
        await store.RecordBackupAsync(fresh, new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero), Ct);
        Assert.Equal([fresh], (await store.ListBackupsAsync(Ct)).Select(r => r.Path));
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 7228);
    }

    [Fact]
    public async Task Stores_opening_an_earlier_database_concurrently_all_open_and_upgrade_it_once()
    {
        string path = Path.Combine(directory, "parallel.db");
        await using (SqliteConnection earlier = new(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString()))
        {
            await earlier.OpenAsync(Ct);
            await using SqliteCommand create = earlier.CreateCommand();
            create.CommandText = "CREATE TABLE kg_backup (path TEXT NOT NULL COLLATE BINARY PRIMARY KEY, created INTEGER NOT NULL) WITHOUT ROWID;";
            await create.ExecuteNonQueryAsync(Ct);
        }

        ILogger logger = logs.CreateLogger("material");
        using ManualResetEventSlim start = new();
        Task<SqliteMaterialStore>[] opening = Enumerable.Range(0, 8).Select(_ => Task.Run(
            () =>
            {
                start.Wait(Ct);
                return SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 30_000, Logger = logger }, Ct);
            },
            Ct)).ToArray();
        start.Set();
        SqliteMaterialStore[] stores = await Task.WhenAll(opening);
        foreach (SqliteMaterialStore store in stores)
        {
            store.Dispose();
        }

        Assert.Single(logs.Entries, e => e.EventId == 7228);
    }

    [Fact]
    public async Task A_checkpoint_blocked_by_a_reader_is_logged_and_completed_at_the_next_pass()
    {
        ILogger logger = logs.CreateLogger("material");
        string path = Path.Combine(directory, "checkpoint.db");
        byte[] marker = Encoding.ASCII.GetBytes(PayloadSecret);
        using SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(
            new SqliteMetadataStoreOptions { Path = path, BusyTimeoutMilliseconds = 100, Logger = logger }, Ct);
        MaterialRecordId id = MaterialRecordId.New();
        await store.PutAsync(MaterialPart, id, new ProtectedRecord(1, marker), Ct);

        // Another connection reads the database inside a transaction, so the log cannot be truncated.
        await using (Microsoft.Data.Sqlite.SqliteConnection reader = new($"Data Source={path};Pooling=False"))
        {
            await reader.OpenAsync(Ct);
            await using Microsoft.Data.Sqlite.SqliteCommand read = reader.CreateCommand();
            read.CommandText = "BEGIN; SELECT count(*) FROM kg_material;";
            _ = await read.ExecuteScalarAsync(Ct);

            await store.ScheduleDeletionAsync(MaterialPart, id, DeletionMode.Purge, Ct);
            CollectingLoggerFactory.LogEntry busy = Assert.Single(logs.Entries, e => e.EventId == 7225);
            Assert.Equal(LogLevel.Debug, busy.Level);
            Assert.Contains("checkpoint.db", busy.Message, StringComparison.Ordinal);
            Assert.Contains("after purge", busy.Message, StringComparison.Ordinal);
            Assert.True(await SqliteMaterialStoreTests.ContainsAsync(path + "-wal", marker));
        }

        // The next pass retries, even without expired records.
        Assert.Equal(0, await store.PurgeExpiredAsync(Ct));
        CollectingLoggerFactory.LogEntry done = Assert.Single(logs.Entries, e => e.EventId == 7224);
        Assert.Equal(LogLevel.Debug, done.Level);
        Assert.Contains("after expired", done.Message, StringComparison.Ordinal);
        Assert.False(await SqliteMaterialStoreTests.ContainsAsync(path + "-wal", marker));
        Assert.False(await SqliteMaterialStoreTests.ContainsAsync(path, marker));
        AssertNoSecrets(logs.Entries);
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
            Assert.DoesNotContain(BodySecret, entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(IndexSecret, entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(PayloadSecret, entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(payloadBase64, entry.Text, StringComparison.Ordinal);
        }
    }
}
