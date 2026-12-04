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
        """;

    private readonly string connectionString;
    private readonly TimeProvider time;

    private SqliteMaterialStore(string fullPath, int busyTimeoutMilliseconds, TimeProvider time, Microsoft.Extensions.Logging.ILogger logger)
    {
        DatabasePath = fullPath;
        Logger = logger;
        this.time = time;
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
        SqliteMaterialStore store = new(fullPath, options.BusyTimeoutMilliseconds, time ?? TimeProvider.System, options.Logger);
        await using SqliteConnection connection = await store.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand wal = connection.CreateCommand();
        wal.CommandText = "PRAGMA journal_mode=WAL;"; // fixed text: SQL
        await wal.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand create = connection.CreateCommand();
        create.CommandText = Schema;
        await create.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        OwnerOnlyFiles.Restrict(fullPath);
        return store;
    }

    /// <inheritdoc/>
    public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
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
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            // SQLITE_CONSTRAINT: the record exists. Identical content is an idempotent retry.
            ProtectedRecord? existing = await GetAnyAsync(connection, partition, id, cancellationToken).ConfigureAwait(false);
            if (existing is null || existing.FormatVersion != record.FormatVersion || !existing.Payload.Span.SequenceEqual(record.Payload.Span))
            {
                throw new StorageConflictException(SqliteStorageMessages.MaterialRecordExists.CurrentValue, ex);
            }
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is 5 or 6)
        {
            throw new StorageUnavailableException(SqliteStorageMessages.MaterialDatabaseBusy.CurrentValue, ex);
        }
    }

    /// <inheritdoc/>
    public async Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand select = connection.CreateCommand();
        select.CommandText = "SELECT format, payload, delete_after, destroyed FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        select.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        select.Parameters.AddWithValue("$id", id.Value);
        await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false) || !await reader.IsDBNullAsync(2, cancellationToken).ConfigureAwait(false)
            || reader.GetInt64(3) != 0)
        {
            return null; // missing, scheduled for deletion, or tagged destroyed
        }

        return new ProtectedRecord(reader.GetInt32(0), (byte[])reader[1]);
    }

    /// <inheritdoc/>
    public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        DateTimeOffset now = time.GetUtcNow();
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        command.Parameters.AddWithValue("$id", id.Value);
        if (mode.Kind == DeletionKind.Purge || mode.WindowDays == 0)
        {
            command.CommandText = "DELETE FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            return now;
        }

        DateTimeOffset after = now.AddDays(Math.Min(mode.WindowDays, Capabilities.MaxDeletionWindowDays));
        command.CommandText = "UPDATE kg_material SET delete_after = $after WHERE ns = $ns AND id = $id AND delete_after IS NULL;"; // fixed text: SQL
        command.Parameters.AddWithValue("$after", after.ToUnixTimeSeconds());
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1 ? after : null;
    }

    /// <inheritdoc/>
    public async Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE kg_material SET delete_after = NULL WHERE ns = $ns AND id = $id AND delete_after IS NOT NULL;"; // fixed text: SQL
        command.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        command.Parameters.AddWithValue("$id", id.Value);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    /// <inheritdoc/>
    public async Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE kg_material SET destroyed = 1 WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        command.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        command.Parameters.AddWithValue("$id", id.Value);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        List<MaterialRecordInfo> result = [];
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
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM kg_material WHERE delete_after IS NOT NULL AND delete_after <= $now;"; // fixed text: SQL
        command.Parameters.AddWithValue("$now", time.GetUtcNow().ToUnixTimeSeconds());
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies the database to <paramref name="destinationPath"/> while it is in use (SQLite online backup).</summary>
    /// <param name="destinationPath">The destination file; it must not exist.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public async Task BackupToAsync(string destinationPath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        OwnerOnlyFiles.CreateEmpty(destinationPath); // owner-only, and fails if anything (even a dangling link) is there

        await using SqliteConnection source = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteConnection target = new(new SqliteConnectionStringBuilder { DataSource = destinationPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        await target.OpenAsync(cancellationToken).ConfigureAwait(false);
        source.BackupDatabase(target);
    }

    /// <inheritdoc/>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using SqliteCommand probe = connection.CreateCommand();
            probe.CommandText = "SELECT count(*) FROM kg_material;"; // fixed text: SQL
            _ = await probe.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            return new BackendHealth(BackendHealthStatus.Healthy, "sqlite-material:" + DatabasePath, []);
        }
        catch (SqliteException ex)
        {
            return new BackendHealth(BackendHealthStatus.Degraded, "sqlite-material:" + DatabasePath, [SqliteStorageMessages.MaterialDatabaseNotAccessible.Filled(ex.SqliteErrorCode)]);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        using SqliteConnection connection = new(connectionString);
        SqliteConnection.ClearPool(connection);
    }

    private static async Task<ProtectedRecord?> GetAnyAsync(SqliteConnection connection, MaterialPartition partition, MaterialRecordId id, CancellationToken ct)
    {
        await using SqliteCommand select = connection.CreateCommand();
        select.CommandText = "SELECT format, payload FROM kg_material WHERE ns = $ns AND id = $id;"; // fixed text: SQL
        select.Parameters.AddWithValue("$ns", partition.Namespace.Value);
        select.Parameters.AddWithValue("$id", id.Value);
        await using SqliteDataReader reader = await select.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? new ProtectedRecord(reader.GetInt32(0), (byte[])reader[1]) : null;
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        SqliteConnection connection = new(connectionString);
        try
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
            await using SqliteCommand pragmas = connection.CreateCommand();
            pragmas.CommandText = "PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;"; // fixed text: SQL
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
