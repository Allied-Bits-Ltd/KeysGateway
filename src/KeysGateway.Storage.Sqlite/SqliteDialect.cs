using System.Data.Common;
using System.Globalization;
using KeysGateway.Storage.Sql;
using KeysGateway.Storage.Sqlite.Translations;
using Microsoft.Data.Sqlite;

namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// The SQLite dialect: WAL journal, <c>synchronous=FULL</c>, foreign keys on, a busy timeout,
/// <c>BEGIN IMMEDIATE</c> write transactions and binary collation on all keys.
/// </summary>
public sealed class SqliteDialect : ISqlDialect
{
    private const int SqliteBusy = 5;
    private const int SqliteLocked = 6;
    private const int SqliteConstraint = 19;
    private const int SqliteConstraintPrimaryKey = 1555;
    private const int SqliteConstraintUnique = 2067;

    private static readonly MetadataStoreCapabilities StoreCapabilities = new("sqlite", MultiWriter: false, IsProductionGrade: true);

    private static readonly string[] MigrationV1 =
    [
        "CREATE TABLE kg_meta (ns TEXT NOT NULL COLLATE BINARY, k TEXT NOT NULL COLLATE BINARY, version INTEGER NOT NULL, " // fixed text: SQL
            + "body BLOB NOT NULL, idx BLOB NOT NULL, PRIMARY KEY (ns, k))", // fixed text: SQL
        "CREATE TABLE kg_meta_index (ns TEXT NOT NULL COLLATE BINARY, k TEXT NOT NULL COLLATE BINARY, " // fixed text: SQL
            + "field TEXT NOT NULL COLLATE BINARY, value TEXT NOT NULL COLLATE BINARY, PRIMARY KEY (ns, k, field), " // fixed text: SQL
            + "FOREIGN KEY (ns, k) REFERENCES kg_meta (ns, k) ON DELETE CASCADE) WITHOUT ROWID", // fixed text: SQL
        "CREATE INDEX kg_meta_index_lookup ON kg_meta_index (ns, field, value, k)", // fixed text: SQL
    ];

    private readonly string connectionPragmas;

    /// <summary>Initializes a new instance of the <see cref="SqliteDialect"/> class.</summary>
    /// <param name="busyTimeoutMilliseconds">The busy timeout, in milliseconds.</param>
    public SqliteDialect(int busyTimeoutMilliseconds)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(busyTimeoutMilliseconds);
        connectionPragmas = string.Create(
            CultureInfo.InvariantCulture,
            $"PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = {busyTimeoutMilliseconds};"); // fixed text: SQL
    }

    /// <inheritdoc/>
    public MetadataStoreCapabilities Capabilities => StoreCapabilities;

    /// <inheritdoc/>
    public int LatestSchemaVersion => 1;

    /// <inheritdoc/>
    public string CreateSchemaTableSql => "CREATE TABLE IF NOT EXISTS kg_schema (version INTEGER NOT NULL PRIMARY KEY)"; // fixed text: SQL

    /// <inheritdoc/>
    public IReadOnlyList<string> GetMigrationStatements(int targetVersion) => targetVersion switch
    {
        1 => MigrationV1,
        _ => throw new ArgumentOutOfRangeException(nameof(targetVersion), targetVersion, SqliteStorageMessages.UnknownSchemaVersion.CurrentValue),
    };

    /// <inheritdoc/>
    public string ParameterName(string name) => "@" + name;

    /// <inheritdoc/>
    public string LimitClause(string limitParameter) => "LIMIT " + limitParameter;

    /// <inheritdoc/>
    public bool IsDuplicateKey(DbException exception)
        => exception is SqliteException { SqliteErrorCode: SqliteConstraint, SqliteExtendedErrorCode: SqliteConstraintPrimaryKey or SqliteConstraintUnique };

    /// <inheritdoc/>
    public bool IsTransient(DbException exception)
        => exception is SqliteException { SqliteErrorCode: SqliteBusy or SqliteLocked };

    /// <inheritdoc/>
    public async Task InitializeDatabaseAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        DbCommand command = connection.CreateCommand();
        await using (command.ConfigureAwait(false))
        {
            command.CommandText = "PRAGMA journal_mode = WAL"; // fixed text: SQL
            object? mode = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(mode as string, "wal", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(SqliteStorageMessages.WalModeFailed.CurrentValue);
            }
        }
    }

    /// <inheritdoc/>
    public async Task ConfigureConnectionAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        DbCommand command = connection.CreateCommand();
        await using (command.ConfigureAwait(false))
        {
#pragma warning disable CA2100 // Constant pragmas; the only variable is an integer formatted by this class.
            command.CommandText = connectionPragmas;
#pragma warning restore CA2100
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public Task<DbTransaction> BeginWriteTransactionAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        if (connection is not SqliteConnection sqlite)
        {
            throw new ArgumentException(SqliteStorageMessages.NotSqliteConnection.CurrentValue, nameof(connection));
        }

        cancellationToken.ThrowIfCancellationRequested();

        // deferred: false issues BEGIN IMMEDIATE, taking the write lock up front so concurrent writers wait on the
        // busy timeout instead of failing with SQLITE_BUSY when upgrading a read lock.
        // Microsoft.Data.Sqlite has no asynchronous BEGIN that takes the deferred flag (its async overloads run synchronously).
#pragma warning disable CA1849
        return Task.FromResult<DbTransaction>(sqlite.BeginTransaction(deferred: false));
#pragma warning restore CA1849
    }
}
