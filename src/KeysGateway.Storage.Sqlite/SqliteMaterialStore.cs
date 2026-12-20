using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;

using KeysGateway.Health;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite.Translations;

using Microsoft.Data.Sqlite;

// "await using" disposals of ADO.NET objects: every awaited operation already uses ConfigureAwait(false).
#pragma warning disable CA2007, MA0004

namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// An opt-in material store in a local SQLite database, for deployments that use only a cloud key service (KMS or Key
/// Vault keys) without a cloud secret store.
/// </summary>
/// <remarks>
/// <para><b>This database is the only copy of the key material.</b> Losing it loses every key, and the metadata-rebuild
/// tool cannot help. The host must therefore require an explicit acknowledgement and configured backups before using it
/// in Production mode. Records are encrypted envelopes (the store never sees plaintext).</para>
/// <para>Deletion windows are recorded and enforced on read: a record scheduled for deletion is invisible and is removed
/// once its window has passed. Records are created once and never overwritten.</para>
/// <para>Removed records are overwritten in the database (<c>secure_delete</c>). After every removal the write-ahead log
/// is checkpointed and truncated, so that earlier versions of the removed pages do not stay in the <c>-wal</c> file while
/// the store is open. A checkpoint that another connection blocks is retried at the next removal or
/// <see cref="PurgeExpiredAsync"/>.</para>
/// </remarks>
public sealed class SqliteMaterialStore : IMaterialStore, IBackendHealthCheck, IDisposable
{
    // fixed text: SQL
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS kg_material (
            ns TEXT NOT NULL COLLATE BINARY,
            id TEXT NOT NULL COLLATE BINARY,
            format INTEGER NOT NULL,
            payload BLOB NOT NULL,
            created INTEGER NOT NULL,
            destroyed INTEGER NOT NULL DEFAULT 0,
            delete_after INTEGER NULL,
            PRIMARY KEY (ns, id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS kg_backup (
            path TEXT NOT NULL COLLATE BINARY PRIMARY KEY,
            created INTEGER NOT NULL,
            seq INTEGER NOT NULL DEFAULT 0
        ) WITHOUT ROWID;
        """;

    // A database created before backups had a sequence number gets the column; its earlier records keep 0 and so stay
    // older than every backup recorded since.
    private const string BackupSequenceColumnCheck = "SELECT count(*) FROM pragma_table_info('kg_backup') WHERE name = 'seq';"; // fixed text: SQL
    private const string BackupSequenceColumnAdd = "ALTER TABLE kg_backup ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;"; // fixed text: SQL

    private const string StoreKind = "material";

    private readonly string connectionString;
    private readonly string connectionPragmas;
    private readonly TimeProvider time;
    private readonly int busyTimeoutMilliseconds;
    private volatile bool checkpointPending;

    private SqliteMaterialStore(string fullPath, int busyTimeoutMilliseconds, TimeProvider time, Microsoft.Extensions.Logging.ILogger logger)
    {
        DatabasePath = fullPath;
        Logger = logger;
        this.time = time;
        this.busyTimeoutMilliseconds = busyTimeoutMilliseconds;
        connectionPragmas = string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA busy_timeout={busyTimeoutMilliseconds};"); // fixed text: SQL; secure_delete overwrites purged records
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            DefaultTimeout = Math.Max(1, (int)Math.Ceiling(busyTimeoutMilliseconds / 1000.0)),
        }.ToString();
    }

    /// <summary>Gets the full database path.</summary>
    public string DatabasePath { get; }

    /// <summary>Gets the logger for diagnostics (Debug and Trace). It never receives stored values.</summary>
    internal Microsoft.Extensions.Logging.ILogger Logger { get; }

    /// <inheritdoc/>
    public MaterialStoreCapabilities Capabilities { get; } = new("sqlite-material", 1024 * 1024, 0, 3650, SupportsPurge: true, IsDurableReplicated: false);

    /// <summary>Opens (and if needed creates) the store.</summary>
    /// <param name="options">The options (the same shape as the metadata store's).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <param name="time">The time provider, or <see langword="null"/> for the system clock.</param>
    /// <returns>The store.</returns>
    public static async Task<SqliteMaterialStore> OpenAsync(SqliteMetadataStoreOptions options, CancellationToken cancellationToken, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Path) || options.Path.StartsWith(':') || options.Path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(SqliteStorageMessages.DatabaseFilePathRequired.CurrentValue, nameof(options));
        }

        string fullPath = Path.GetFullPath(options.Path);
        SqlitePathGuard.EnsureLocal(fullPath);
        if (options.BusyTimeoutMilliseconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.BusyTimeoutMilliseconds, SqliteStorageMessages.BusyTimeoutNegative.CurrentValue);
        }

        SqliteMaterialStore store = new(fullPath, options.BusyTimeoutMilliseconds, time ?? TimeProvider.System, options.Logger);
        long start = Stopwatch.GetTimestamp();
        store.Logger.LogSqliteOpening(StoreKind, fullPath, options.BusyTimeoutMilliseconds);
        OwnerOnlyFiles.CreateIfMissing(fullPath); // owner-only from the first byte; SQLite gives its -wal and -shm files the same mode
        await using SqliteConnection connection = await store.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand wal = connection.CreateCommand();
        wal.CommandText = "PRAGMA journal_mode=WAL;"; // fixed text: SQL
        await wal.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand create = connection.CreateCommand();
        create.CommandText = Schema;
        await create.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        await UpgradeBackupRecordsAsync(store, connection, cancellationToken).ConfigureAwait(false);
        OwnerOnlyFiles.Restrict(fullPath);
        store.Logger.LogSqliteOpened(StoreKind, fullPath, ElapsedMs(start));
        return store;
    }

    // Adds the sequence number to the backup records of a database created before it existed. Another process may open
    // the same database at the same moment, so the check is repeated under the write lock (BEGIN IMMEDIATE) and only
    // one of them adds the column.
    private static async Task UpgradeBackupRecordsAsync(SqliteMaterialStore store, SqliteConnection connection, CancellationToken cancellationToken)
    {
        if (await HasBackupSequenceAsync(connection, null, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        // Microsoft.Data.Sqlite has no asynchronous BEGIN that takes the deferred flag (its async overloads run synchronously).
#pragma warning disable CA1849
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
#pragma warning restore CA1849
        if (await HasBackupSequenceAsync(connection, transaction, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        await using SqliteCommand add = connection.CreateCommand();
        add.Transaction = transaction;
        add.CommandText = BackupSequenceColumnAdd;
        await add.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand count = connection.CreateCommand();
        count.Transaction = transaction;
        count.CommandText = "SELECT count(*) FROM kg_backup;"; // fixed text: SQL
        long records = Convert.ToInt64(await count.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        store.Logger.LogSqliteBackupRecordsUpgraded(store.DatabasePath, records);
    }

    private static async Task<bool> HasBackupSequenceAsync(SqliteConnection connection, SqliteTransaction? transaction, CancellationToken cancellationToken)
    {
        await using SqliteCommand check = connection.CreateCommand();
        check.Transaction = transaction;
        check.CommandText = BackupSequenceColumnCheck;
        return Convert.ToInt64(await check.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture) > 0;
    }

    /// <inheritdoc/>
    public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand insert = connection.CreateCommand();
        insert.CommandText = "INSERT INTO kg_material (ns, id, format, payload, created) VALUES ($ns, $id, $format, $payload, $created);"; // fixed text: SQL
        insert.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        insert.Parameters.AddWithValue("$id", id.Value);
        insert.Parameters.AddWithValue("$format", record.FormatVersion);
        insert.Parameters.AddWithValue("$payload", record.Payload.ToArray());
        insert.Parameters.AddWithValue("$created", time.GetUtcNow().ToUnixTimeSeconds());
        try
        {
            int rows = await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            Logger.LogSqliteMaterialInsert(partition.Namespace.Value, id.Value, record.FormatVersion, record.Payload.Length, rows, ElapsedMs(start));
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            // SQLITE_CONSTRAINT: the record exists. Identical content is an idempotent retry.
            ProtectedRecord? existing = await GetAnyAsync(connection, partition, id, cancellationToken).ConfigureAwait(false);
            if (existing is null || existing.FormatVersion != record.FormatVersion || !existing.Payload.Span.SequenceEqual(record.Payload.Span))
            {
                Logger.LogSqliteMaterialPutConflict(partition.Namespace.Value, id.Value);
                throw new StorageConflictException(SqliteStorageMessages.MaterialRecordExists.CurrentValue, ex);
            }

            Logger.LogSqliteMaterialPutRetry(partition.Namespace.Value, id.Value);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is 5 or 6)
        {
            Logger.LogSqliteBusy(StoreKind, DatabasePath, "insert", ex.SqliteErrorCode, ElapsedMs(start), busyTimeoutMilliseconds);
            throw new StorageUnavailableException(SqliteStorageMessages.MaterialDatabaseBusy.CurrentValue, ex);
        }
    }

    /// <inheritdoc/>
    public async Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand select = connection.CreateCommand();
        select.CommandText = "SELECT format, payload, delete_after, destroyed FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        select.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        select.Parameters.AddWithValue("$id", id.Value);
        await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            Logger.LogSqliteMaterialSelect(partition.Namespace.Value, id.Value, "missing", 0, 0, ElapsedMs(start));
            return null;
        }

        if (!await reader.IsDBNullAsync(2, cancellationToken).ConfigureAwait(false) || reader.GetInt64(3) != 0)
        {
            // Scheduled for deletion, or tagged destroyed: never served.
            string outcome = reader.GetInt64(3) != 0 ? "destroyed" : "pending-deletion";
            Logger.LogSqliteMaterialSelect(partition.Namespace.Value, id.Value, outcome, 0, 0, ElapsedMs(start));
            return null;
        }

        ProtectedRecord record = new(reader.GetInt32(0), (byte[])reader[1]);
        Logger.LogSqliteMaterialSelect(partition.Namespace.Value, id.Value, "found", record.FormatVersion, record.Payload.Length, ElapsedMs(start));
        return record;
    }

    /// <inheritdoc/>
    public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        DateTimeOffset now = time.GetUtcNow();
        long start = Stopwatch.GetTimestamp();
        string ns = partition.Namespace.Value;
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.Parameters.AddWithValue("$ns", ns);
        command.Parameters.AddWithValue("$id", id.Value);
        if (mode.Kind == DeletionKind.Purge || mode.WindowDays == 0)
        {
            command.CommandText = "DELETE FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
            int deleted = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            Logger.LogSqliteMaterialStatement("delete", ns, id.Value, deleted, ElapsedMs(start));
            Logger.LogSqliteMaterialPurged(ns, id.Value, mode.Kind.ToString(), deleted);
            if (deleted > 0 || checkpointPending)
            {
                await CheckpointAsync(connection, "purge").ConfigureAwait(false);
            }

            return now;
        }

        int windowDays = Math.Min(mode.WindowDays, Capabilities.MaxDeletionWindowDays);
        DateTimeOffset after = now.AddDays(windowDays);
        command.CommandText = "UPDATE kg_material SET delete_after = $after WHERE ns = $ns AND id = $id AND delete_after IS NULL;"; // fixed text: SQL
        command.Parameters.AddWithValue("$after", after.ToUnixTimeSeconds());
        int rows = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteMaterialStatement("schedule-deletion", ns, id.Value, rows, ElapsedMs(start));
        if (rows != 1)
        {
            Logger.LogSqliteMaterialDeletionNotScheduled(ns, id.Value);
            return null;
        }

        Logger.LogSqliteMaterialDeletionScheduled(ns, id.Value, after.ToString("O", CultureInfo.InvariantCulture), windowDays, mode.WindowDays);
        return after;
    }

    /// <inheritdoc/>
    public async Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE kg_material SET delete_after = NULL WHERE ns = $ns AND id = $id AND delete_after IS NOT NULL;"; // fixed text: SQL
        command.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        command.Parameters.AddWithValue("$id", id.Value);
        int rows = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteMaterialStatement("cancel-deletion", partition.Namespace.Value, id.Value, rows, ElapsedMs(start));
        return rows == 1;
    }

    /// <inheritdoc/>
    public async Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE kg_material SET destroyed = 1 WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        command.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        command.Parameters.AddWithValue("$id", id.Value);
        int rows = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteMaterialStatement("mark-destroyed", partition.Namespace.Value, id.Value, rows, ElapsedMs(start));
    }

    /// <inheritdoc/>
    public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        List<MaterialRecordInfo> result = [];
        long start = Stopwatch.GetTimestamp();
        await using (SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            await using SqliteCommand select = connection.CreateCommand();
            select.CommandText = "SELECT id, created, destroyed, delete_after FROM kg_material WHERE ns = $ns ORDER BY id;"; // fixed text: SQL
            select.Parameters.AddWithValue("$ns", partition.Namespace.Value);
            await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (MaterialRecordId.TryParse(reader.GetString(0), out MaterialRecordId recordId))
                {
                    bool pending = !await reader.IsDBNullAsync(3, cancellationToken).ConfigureAwait(false);
                    result.Add(new MaterialRecordInfo(recordId, DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1)), reader.GetInt64(2) != 0, pending));
                }
            }
        }

        Logger.LogSqliteMaterialList(partition.Namespace.Value, result.Count, ElapsedMs(start));
        foreach (MaterialRecordInfo info in result)
        {
            yield return info;
        }
    }

    /// <summary>Removes records whose deletion window has passed.</summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The number of records removed.</returns>
    public async Task<int> PurgeExpiredAsync(CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM kg_material WHERE delete_after IS NOT NULL AND delete_after <= $now;"; // fixed text: SQL
        command.Parameters.AddWithValue("$now", time.GetUtcNow().ToUnixTimeSeconds());
        int removed = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteMaterialExpiredRemoved(removed, ElapsedMs(start));
        if (removed > 0 || checkpointPending)
        {
            await CheckpointAsync(connection, "expired").ConfigureAwait(false);
        }

        return removed;
    }

    /// <summary>Copies the database to <paramref name="destinationPath"/> while it is in use (SQLite online backup).</summary>
    /// <param name="destinationPath">The destination file; it must not exist.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public async Task BackupToAsync(string destinationPath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        OwnerOnlyFiles.CreateEmpty(destinationPath); // owner-only, and fails if anything (even a dangling link) is there

        long start = Stopwatch.GetTimestamp();
        Logger.LogSqliteBackupStarted(StoreKind, DatabasePath, destinationPath);
        await using (SqliteConnection source = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            await using SqliteConnection target = new(new SqliteConnectionStringBuilder { DataSource = destinationPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
            await target.OpenAsync(cancellationToken).ConfigureAwait(false);
            source.BackupDatabase(target);
        }

        Logger.LogSqliteBackupFinished(StoreKind, DatabasePath, destinationPath, ElapsedMs(start), new FileInfo(destinationPath).Length);
    }

    /// <summary>
    /// Records a backup file that the caller wrote with <see cref="BackupToAsync"/>, so that retention later deletes only
    /// files it can find here, never a file someone else put in the backup directory. Each record gets the next sequence
    /// number, which orders the backups: unlike <paramref name="created"/> it does not depend on the clock.
    /// </summary>
    /// <param name="path">The backup file's full path.</param>
    /// <param name="created">When the backup was made.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public async Task RecordBackupAsync(string path, DateTimeOffset created, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "INSERT OR REPLACE INTO kg_backup (path, created, seq) VALUES ($path, $created, (SELECT coalesce(max(seq), 0) + 1 FROM kg_backup));"; // fixed text: SQL
        command.Parameters.AddWithValue("$path", path);
        command.Parameters.AddWithValue("$created", created.ToUnixTimeSeconds());
        int rows = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteBackupRecordStatement("record", path, rows, ElapsedMs(start));
    }

    /// <summary>
    /// Lists the backups recorded with <see cref="RecordBackupAsync"/>, the last recorded first. The order is the order in
    /// which they were recorded, not their time: a clock that once ran ahead cannot make a new backup look older.
    /// </summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The recorded backups.</returns>
    public async Task<IReadOnlyList<SqliteBackupRecord>> ListBackupsAsync(CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        List<SqliteBackupRecord> result = [];
        await using (SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            await using SqliteCommand select = connection.CreateCommand();
            select.CommandText = "SELECT path, created, seq FROM kg_backup ORDER BY seq DESC, created DESC, path DESC;"; // fixed text: SQL
            await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                result.Add(new SqliteBackupRecord(reader.GetString(0), DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1))) { Sequence = reader.GetInt64(2) });
            }
        }

        Logger.LogSqliteBackupRecordList(result.Count, ElapsedMs(start));
        return result;
    }

    /// <summary>Removes a backup from the records, after its file was deleted.</summary>
    /// <param name="path">The path as recorded.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public async Task ForgetBackupAsync(string path, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        long start = Stopwatch.GetTimestamp();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM kg_backup WHERE path = $path;"; // fixed text: SQL
        command.Parameters.AddWithValue("$path", path);
        int rows = await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        Logger.LogSqliteBackupRecordStatement("forget", path, rows, ElapsedMs(start));
    }

    /// <inheritdoc/>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        try
        {
            await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using SqliteCommand probe = connection.CreateCommand();
            probe.CommandText = "SELECT count(*) FROM kg_material;"; // fixed text: SQL
            _ = await probe.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            Logger.LogSqliteMaterialHealth(DatabasePath, nameof(BackendHealthStatus.Healthy), 0, ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Healthy, "sqlite-material:" + DatabasePath, []);
        }
        catch (SqliteException ex)
        {
            Logger.LogSqliteMaterialHealth(DatabasePath, nameof(BackendHealthStatus.Degraded), ex.SqliteErrorCode, ElapsedMs(start));
            return new BackendHealth(BackendHealthStatus.Degraded, "sqlite-material:" + DatabasePath, [SqliteStorageMessages.MaterialDatabaseNotAccessible.Filled(ex.SqliteErrorCode)]);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        using SqliteConnection connection = new(connectionString);
        SqliteConnection.ClearPool(connection);
    }

    private static double ElapsedMs(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);

    private static async Task<ProtectedRecord?> GetAnyAsync(SqliteConnection connection, MaterialPartition partition, MaterialRecordId id, CancellationToken ct)
    {
        await using SqliteCommand select = connection.CreateCommand();
        select.CommandText = "SELECT format, payload FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        select.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        select.Parameters.AddWithValue("$id", id.Value);
        await using SqliteDataReader reader = await select.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? new ProtectedRecord(reader.GetInt32(0), (byte[])reader[1]) : null;
    }

    /// <summary>
    /// Copies the write-ahead log into the database and truncates it, so that the log keeps no earlier version of the
    /// pages of removed records. Runs after the removal is committed, without the caller's cancellation token: a
    /// cancelled request must not leave the removed records in the log.
    /// </summary>
    private async Task CheckpointAsync(SqliteConnection connection, string reason)
    {
        long start = Stopwatch.GetTimestamp();
        try
        {
            await using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);"; // fixed text: SQL
            await using SqliteDataReader reader = await command.ExecuteReaderAsync(CancellationToken.None).ConfigureAwait(false);
            bool busy = !await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false) || reader.GetInt64(0) != 0;
            long frames = busy ? 0 : reader.GetInt64(1);
            checkpointPending = busy;
            if (busy)
            {
                Logger.LogSqliteMaterialCheckpointBusy(DatabasePath, reason, 0, ElapsedMs(start));
            }
            else
            {
                Logger.LogSqliteMaterialCheckpointed(DatabasePath, reason, frames, ElapsedMs(start));
            }
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is 5 or 6)
        {
            // SQLITE_BUSY or SQLITE_LOCKED: the removal is committed; the log is truncated at the next opportunity.
            checkpointPending = true;
            Logger.LogSqliteMaterialCheckpointBusy(DatabasePath, reason, ex.SqliteErrorCode, ElapsedMs(start));
        }
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        SqliteConnection connection = new(connectionString);
        try
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
            await using SqliteCommand pragmas = connection.CreateCommand();
#pragma warning disable CA2100 // Constant pragmas; the only variable is an integer formatted by this class.
            pragmas.CommandText = connectionPragmas;
#pragma warning restore CA2100
            await pragmas.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
