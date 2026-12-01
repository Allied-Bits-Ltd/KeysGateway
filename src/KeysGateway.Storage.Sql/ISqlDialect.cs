using System.Data.Common;

namespace KeysGateway.Storage.Sql;

/// <summary>
/// The database-specific parts of <see cref="SqlMetadataStore"/>: DDL, parameter syntax, error classification,
/// connection setup and write locking.
/// </summary>
/// <remarks>
/// The store uses these tables, which every dialect must create with binary (ordinal) collation on all text columns:
/// <list type="bullet">
/// <item><c>kg_schema(version)</c>: one row per applied schema version.</item>
/// <item><c>kg_meta(ns, k, version, body, idx)</c>, primary key <c>(ns, k)</c>: documents. <c>idx</c> holds the
/// encoded index fields so a read needs one row.</item>
/// <item><c>kg_meta_index(ns, k, field, value)</c>, primary key <c>(ns, k, field)</c>, with an index on
/// <c>(ns, field, value, k)</c>: one row per indexed field, used by query filters.</item>
/// </list>
/// </remarks>
public interface ISqlDialect
{
    /// <summary>Gets the capabilities reported by the store.</summary>
    MetadataStoreCapabilities Capabilities { get; }

    /// <summary>Gets the latest schema version this dialect can create.</summary>
    int LatestSchemaVersion { get; }

    /// <summary>Gets the statement that creates the <c>kg_schema</c> table if it does not exist.</summary>
    string CreateSchemaTableSql { get; }

    /// <summary>Gets the statements that upgrade the schema from <paramref name="targetVersion"/> - 1 to <paramref name="targetVersion"/>.</summary>
    /// <param name="targetVersion">The version to migrate to: 1 to <see cref="LatestSchemaVersion"/>.</param>
    /// <returns>The DDL statements, run in order within one transaction.</returns>
    IReadOnlyList<string> GetMigrationStatements(int targetVersion);

    /// <summary>Formats a parameter placeholder, for example <c>@name</c>.</summary>
    /// <param name="name">The parameter name (letters and digits only).</param>
    /// <returns>The placeholder, also used as the parameter name.</returns>
    string ParameterName(string name);

    /// <summary>Formats a clause that limits the number of rows returned by a query.</summary>
    /// <param name="limitParameter">The placeholder of the limit parameter.</param>
    /// <returns>The clause, appended after <c>ORDER BY</c>.</returns>
    string LimitClause(string limitParameter);

    /// <summary>Checks whether an exception is a primary-key or unique-constraint violation.</summary>
    /// <param name="exception">The exception.</param>
    /// <returns><see langword="true"/> for a duplicate key.</returns>
    bool IsDuplicateKey(DbException exception);

    /// <summary>Checks whether an exception is transient (busy, locked, unreachable) and may succeed on retry.</summary>
    /// <param name="exception">The exception.</param>
    /// <returns><see langword="true"/> if transient.</returns>
    bool IsTransient(DbException exception);

    /// <summary>Prepares the database once at startup, outside any transaction (for example, sets the journal mode).</summary>
    /// <param name="connection">An open connection.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    Task InitializeDatabaseAsync(DbConnection connection, CancellationToken cancellationToken);

    /// <summary>Configures a newly opened connection (for example, per-connection pragmas).</summary>
    /// <param name="connection">The open connection.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    Task ConfigureConnectionAsync(DbConnection connection, CancellationToken cancellationToken);

    /// <summary>Begins a write transaction that takes the write lock up front where the database needs it.</summary>
    /// <param name="connection">The open connection.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The transaction.</returns>
    Task<DbTransaction> BeginWriteTransactionAsync(DbConnection connection, CancellationToken cancellationToken);
}
