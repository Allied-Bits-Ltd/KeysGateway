using System.Data;
using System.Data.Common;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using KeysGateway.Storage.Sql.Translations;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Storage.Sql;

/// <summary>
/// A provider-neutral <see cref="IMetadataStore"/> over plain ADO.NET. Database specifics come from an
/// <see cref="ISqlDialect"/>.
/// </summary>
/// <remarks>
/// <para>Create-if-absent is an <c>INSERT</c> against the primary key; compare-and-swap is a conditional
/// <c>UPDATE … WHERE version = @expected</c>; both rewrite the index rows in the same write transaction.</para>
/// <para>Call <see cref="EnsureSchemaAsync"/> once at startup before using the store. Document bodies are never logged
/// or included in exception messages.</para>
/// </remarks>
public class SqlMetadataStore : IMetadataStore
{
    private readonly Func<DbConnection> connectionFactory;
    private readonly ISqlDialect dialect;
    private readonly string pNs;
    private readonly string pKey;
    private readonly string pVersion;
    private readonly string pBody;
    private readonly string pIdx;
    private readonly string pField;
    private readonly string pValue;
    private readonly string selectSql;
    private readonly string insertSql;
    private readonly string updateSql;
    private readonly string deleteIndexSql;
    private readonly string insertIndexSql;

    /// <summary>Initializes a new instance of the <see cref="SqlMetadataStore"/> class.</summary>
    /// <param name="connectionFactory">Creates a new, unopened connection to the database.</param>
    /// <param name="dialect">The database dialect.</param>
    /// <param name="logger">The logger for diagnostics, or <see langword="null"/> for none.</param>
    public SqlMetadataStore(Func<DbConnection> connectionFactory, ISqlDialect dialect, Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(connectionFactory);
        ArgumentNullException.ThrowIfNull(dialect);
        Logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        this.connectionFactory = connectionFactory;
        this.dialect = dialect;
        pNs = dialect.ParameterName("ns");
        pKey = dialect.ParameterName("k");
        pVersion = dialect.ParameterName("v");
        pBody = dialect.ParameterName("body");
        pIdx = dialect.ParameterName("idx");
        pField = dialect.ParameterName("f");
        pValue = dialect.ParameterName("val");
        selectSql = $"SELECT version, body, idx FROM kg_meta WHERE ns = {pNs} AND k = {pKey}"; // fixed text: SQL
        insertSql = $"INSERT INTO kg_meta (ns, k, version, body, idx) VALUES ({pNs}, {pKey}, 1, {pBody}, {pIdx})"; // fixed text: SQL
        updateSql = $"UPDATE kg_meta SET body = {pBody}, idx = {pIdx}, version = version + 1 WHERE ns = {pNs} AND k = {pKey} AND version = {pVersion}"; // fixed text: SQL
        deleteIndexSql = $"DELETE FROM kg_meta_index WHERE ns = {pNs} AND k = {pKey}"; // fixed text: SQL
        insertIndexSql = $"INSERT INTO kg_meta_index (ns, k, field, value) VALUES ({pNs}, {pKey}, {pField}, {pValue})"; // fixed text: SQL
    }

    /// <inheritdoc/>
    public MetadataStoreCapabilities Capabilities => dialect.Capabilities;

    /// <summary>Gets the dialect.</summary>
    protected ISqlDialect Dialect => dialect;

    /// <summary>Gets the logger for diagnostics (Debug and Trace). It never receives stored values.</summary>
    protected Microsoft.Extensions.Logging.ILogger Logger { get; }

    /// <summary>
    /// Creates or upgrades the schema to the latest version (forward-only). Refuses a database whose schema is newer
    /// than this software.
    /// </summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    /// <exception cref="InvalidOperationException">The database schema is newer than this software supports.</exception>
    public async Task EnsureSchemaAsync(CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        try
        {
            DbConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                await dialect.InitializeDatabaseAsync(connection, cancellationToken).ConfigureAwait(false);

                // Back up an existing database before upgrading it. A fresh database (version 0) needs none.
                DbCommand probe = CreateCommand(connection, null, dialect.CreateSchemaTableSql);
                await using (probe.ConfigureAwait(false))
                {
                    await probe.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                int before = await ReadSchemaVersionAsync(connection, null, cancellationToken).ConfigureAwait(false);
                Logger.LogSqlSchemaChecked(before, dialect.LatestSchemaVersion);
                if (before > 0 && before < dialect.LatestSchemaVersion)
                {
                    await BeforeMigrationAsync(before, dialect.LatestSchemaVersion, cancellationToken).ConfigureAwait(false);
                }

                DbTransaction transaction = await dialect.BeginWriteTransactionAsync(connection, cancellationToken).ConfigureAwait(false);
                await using (transaction.ConfigureAwait(false))
                {
                    await ExecuteAsync(connection, transaction, dialect.CreateSchemaTableSql, cancellationToken).ConfigureAwait(false);
                    int current = await ReadSchemaVersionAsync(connection, transaction, cancellationToken).ConfigureAwait(false);

                    if (current > dialect.LatestSchemaVersion)
                    {
                        throw new InvalidOperationException(
                            SqlStorageMessages.SchemaVersionTooNew.Filled(current, dialect.LatestSchemaVersion));
                    }

                    for (int version = current + 1; version <= dialect.LatestSchemaVersion; version++)
                    {
                        IReadOnlyList<string> statements = dialect.GetMigrationStatements(version);
                        Logger.LogSqlMigrationStep(version, statements.Count);
                        foreach (string statement in statements)
                        {
                            await ExecuteAsync(connection, transaction, statement, cancellationToken).ConfigureAwait(false);
                        }

                        DbCommand record = CreateCommand(connection, transaction, $"INSERT INTO kg_schema (version) VALUES ({pVersion})"); // fixed text: SQL
                        await using (record.ConfigureAwait(false))
                        {
                            AddParameter(record, pVersion, DbType.Int64, (long)version);
                            await record.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                        }
                    }

                    await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                    if (current < dialect.LatestSchemaVersion)
                    {
                        Logger.LogSqlMigrationCompleted(current, dialect.LatestSchemaVersion, ElapsedMs(start));
                    }
                }
            }
        }
        catch (DbException ex) when (dialect.IsTransient(ex))
        {
            throw Unavailable(ex, "schema", string.Empty, start);
        }
    }

    /// <inheritdoc/>
    public async Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        string ns = Namespace(key);
        List<KeyValuePair<string, string>> fields = IndexFields(document.Index);
        long start = Stopwatch.GetTimestamp();
        try
        {
            DbConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                DbTransaction transaction = await dialect.BeginWriteTransactionAsync(connection, cancellationToken).ConfigureAwait(false);
                await using (transaction.ConfigureAwait(false))
                {
                    int rows;
                    try
                    {
                        DbCommand insert = CreateCommand(connection, transaction, insertSql);
                        await using (insert.ConfigureAwait(false))
                        {
                            AddParameter(insert, pNs, DbType.String, ns);
                            AddParameter(insert, pKey, DbType.String, key.Key);
                            AddParameter(insert, pBody, DbType.Binary, document.Body.ToArray());
                            AddParameter(insert, pIdx, DbType.Binary, IndexCodec.Encode(fields));
                            rows = await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                        }
                    }
                    catch (DbException ex) when (dialect.IsDuplicateKey(ex))
                    {
                        await transaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                        Logger.LogSqlInsertExists(ns, key.Key, ElapsedMs(start));
                        return null;
                    }

                    await InsertIndexRowsAsync(connection, transaction, ns, key.Key, fields, cancellationToken).ConfigureAwait(false);
                    await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                    Logger.LogSqlInsert(ns, key.Key, rows, 1, document.Body.Length, fields.Count, ElapsedMs(start));
                    return new ETag(1);
                }
            }
        }
        catch (DbException ex) when (dialect.IsTransient(ex))
        {
            throw Unavailable(ex, "insert", ns, start);
        }
    }

    /// <inheritdoc/>
    public async Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken)
    {
        string ns = Namespace(key);
        long start = Stopwatch.GetTimestamp();
        try
        {
            DbConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                DbCommand select = CreateCommand(connection, null, selectSql);
                await using (select.ConfigureAwait(false))
                {
                    AddParameter(select, pNs, DbType.String, ns);
                    AddParameter(select, pKey, DbType.String, key.Key);
                    DbDataReader reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                    await using (reader.ConfigureAwait(false))
                    {
                        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                        {
                            Logger.LogSqlSelectMissing(ns, key.Key, ElapsedMs(start));
                            return null;
                        }

                        MetaEntry entry = ReadEntry(reader, key, firstColumn: 0);
                        Logger.LogSqlSelect(ns, key.Key, entry.ETag.Version, entry.Document.Body.Length, ElapsedMs(start));
                        return entry;
                    }
                }
            }
        }
        catch (DbException ex) when (dialect.IsTransient(ex))
        {
            throw Unavailable(ex, "select", ns, start);
        }
    }

    /// <inheritdoc/>
    public async Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        string ns = Namespace(key);
        List<KeyValuePair<string, string>> fields = IndexFields(document.Index);
        long start = Stopwatch.GetTimestamp();
        try
        {
            DbConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                DbTransaction transaction = await dialect.BeginWriteTransactionAsync(connection, cancellationToken).ConfigureAwait(false);
                await using (transaction.ConfigureAwait(false))
                {
                    int affected;
                    DbCommand update = CreateCommand(connection, transaction, updateSql);
                    await using (update.ConfigureAwait(false))
                    {
                        AddParameter(update, pNs, DbType.String, ns);
                        AddParameter(update, pKey, DbType.String, key.Key);
                        AddParameter(update, pVersion, DbType.Int64, expected.Version);
                        AddParameter(update, pBody, DbType.Binary, document.Body.ToArray());
                        AddParameter(update, pIdx, DbType.Binary, IndexCodec.Encode(fields));
                        affected = await update.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    }

                    if (affected != 1)
                    {
                        await transaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                        Logger.LogSqlUpdateCasConflict(ns, key.Key, expected.Version, affected, ElapsedMs(start));
                        return null;
                    }

                    DbCommand delete = CreateCommand(connection, transaction, deleteIndexSql);
                    await using (delete.ConfigureAwait(false))
                    {
                        AddParameter(delete, pNs, DbType.String, ns);
                        AddParameter(delete, pKey, DbType.String, key.Key);
                        int deleted = await delete.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                        Logger.LogSqlIndexRows("delete-index", ns, key.Key, deleted);
                    }

                    await InsertIndexRowsAsync(connection, transaction, ns, key.Key, fields, cancellationToken).ConfigureAwait(false);
                    await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                    Logger.LogSqlUpdateCas(ns, key.Key, expected.Version, affected, expected.Version + 1, document.Body.Length, fields.Count, ElapsedMs(start));
                    return new ETag(expected.Version + 1);
                }
            }
        }
        catch (DbException ex) when (dialect.IsTransient(ex))
        {
            throw Unavailable(ex, "update-cas", ns, start);
        }
    }

    /// <inheritdoc/>
    /// <remarks>The page is read with one statement and buffered, so no connection is held while the caller iterates.</remarks>
    public IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (partition.Namespace.IsDefault)
        {
            throw new ArgumentException(SqlStorageMessages.PartitionUninitialized.CurrentValue, nameof(partition));
        }

        if (page.Limit < 1)
        {
            throw new ArgumentException(SqlStorageMessages.PageUninitialized.CurrentValue, nameof(page));
        }

        return QueryIteratorAsync(partition, filter, page, cancellationToken);
    }

    /// <summary>Opens and configures a new connection.</summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The open connection, owned by the caller.</returns>
    protected async Task<DbConnection> OpenConnectionAsync(CancellationToken cancellationToken)
    {
        DbConnection connection = connectionFactory();
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            await dialect.ConfigureConnectionAsync(connection, cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Called before an existing database is upgraded from <paramref name="fromVersion"/> to <paramref name="toVersion"/>.
    /// A store that can back itself up does so here; the migration does not start if this throws.
    /// </summary>
    /// <param name="fromVersion">The current schema version (at least 1).</param>
    /// <param name="toVersion">The version about to be applied.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    protected virtual Task BeforeMigrationAsync(int fromVersion, int toVersion, CancellationToken cancellationToken) => Task.CompletedTask;

    private static async Task<int> ReadSchemaVersionAsync(DbConnection connection, DbTransaction? transaction, CancellationToken cancellationToken)
    {
        DbCommand query = CreateCommand(connection, transaction, "SELECT MAX(version) FROM kg_schema"); // fixed text: SQL
        await using (query.ConfigureAwait(false))
        {
            object? result = await query.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            return result is null or DBNull ? 0 : Convert.ToInt32(result, CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Creates a command whose text is built only from constants, dialect fragments and placeholders.</summary>
    private static DbCommand CreateCommand(DbConnection connection, DbTransaction? transaction, string sql)
    {
        DbCommand command = connection.CreateCommand();
#pragma warning disable CA2100 // SQL text is assembled from constants and dialect placeholders only; all values are bound parameters.
        command.CommandText = sql;
#pragma warning restore CA2100
        command.Transaction = transaction;
        return command;
    }

    private static DbParameter AddParameter(DbCommand command, string name, DbType type, object value)
    {
        DbParameter parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.DbType = type;
        parameter.Value = value;
        command.Parameters.Add(parameter);
        return parameter;
    }

    private static async Task ExecuteAsync(DbConnection connection, DbTransaction transaction, string sql, CancellationToken cancellationToken)
    {
        DbCommand command = CreateCommand(connection, transaction, sql);
        await using (command.ConfigureAwait(false))
        {
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static string Namespace(MetaKey key)
        => key.Partition.Namespace.IsDefault || key.Key is null
            ? throw new ArgumentException(SqlStorageMessages.KeyUninitialized.CurrentValue, nameof(key))
            : key.Partition.Namespace.Value;

    private static List<KeyValuePair<string, string>> IndexFields(IReadOnlyDictionary<string, string> index)
    {
        ArgumentNullException.ThrowIfNull(index);
        List<KeyValuePair<string, string>> fields = new(index.Count);
        foreach (KeyValuePair<string, string> pair in index)
        {
            if (pair.Key is null || pair.Value is null)
            {
                throw new ArgumentException(SqlStorageMessages.IndexValuesNull.CurrentValue, nameof(index));
            }

            fields.Add(pair);
        }

        fields.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
        return fields;
    }

    /// <summary>Returns the smallest string greater than every string that starts with <paramref name="prefix"/>.</summary>
    /// <remarks>Prefixes use the <see cref="MetaKey"/> alphabet (ASCII below 0x7F), so incrementing the last character never overflows.</remarks>
    private static string PrefixUpperBound(string prefix)
        => string.Concat(prefix.AsSpan(0, prefix.Length - 1), ((char)(prefix[^1] + 1)).ToString());

    private static MetaEntry ReadEntry(DbDataReader reader, MetaKey key, int firstColumn)
    {
        long version = reader.GetInt64(firstColumn);
        byte[] body = (byte[])reader.GetValue(firstColumn + 1);
        byte[] idx = (byte[])reader.GetValue(firstColumn + 2);
        return new MetaEntry(key, new MetaDocument(body, IndexCodec.Decode(idx)), new ETag(version));
    }

    /// <summary>Returns the milliseconds elapsed since <paramref name="start"/> (a <see cref="Stopwatch"/> timestamp), for logs.</summary>
    /// <param name="start">The start timestamp.</param>
    /// <returns>The elapsed milliseconds, rounded to two decimals.</returns>
    private static double ElapsedMs(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);

    private StorageUnavailableException Unavailable(DbException ex, string statement, string ns, long start)
    {
        Logger.LogSqlDatabaseUnavailable(statement, ns, ElapsedMs(start), ex.GetType().Name, ex.ErrorCode);
        return new StorageUnavailableException(SqlStorageMessages.DatabaseUnavailable.CurrentValue, ex);
    }

    private async Task InsertIndexRowsAsync(
        DbConnection connection,
        DbTransaction transaction,
        string ns,
        string key,
        List<KeyValuePair<string, string>> fields,
        CancellationToken cancellationToken)
    {
        if (fields.Count == 0)
        {
            return;
        }

        DbCommand insert = CreateCommand(connection, transaction, insertIndexSql);
        await using (insert.ConfigureAwait(false))
        {
            AddParameter(insert, pNs, DbType.String, ns);
            AddParameter(insert, pKey, DbType.String, key);
            DbParameter fieldParameter = AddParameter(insert, pField, DbType.String, string.Empty);
            DbParameter valueParameter = AddParameter(insert, pValue, DbType.String, string.Empty);
            int rows = 0;
            foreach (KeyValuePair<string, string> field in fields)
            {
                fieldParameter.Value = field.Key;
                valueParameter.Value = field.Value;
                rows += await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            Logger.LogSqlIndexRows("insert-index", ns, key, rows);
        }
    }

    private async IAsyncEnumerable<MetaEntry> QueryIteratorAsync(
        MetaPartition partition,
        MetaFilter filter,
        MetaPage page,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        List<MetaEntry> entries = await QueryPageAsync(partition, filter, page, cancellationToken).ConfigureAwait(false);
        foreach (MetaEntry entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return entry;
        }
    }

    private async Task<List<MetaEntry>> QueryPageAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
    {
        string ns = partition.Namespace.Value;
        long start = Stopwatch.GetTimestamp();
        try
        {
            DbConnection connection = await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                DbCommand command = connection.CreateCommand();
                await using (command.ConfigureAwait(false))
                {
                    StringBuilder sql = new($"SELECT m.k, m.version, m.body, m.idx FROM kg_meta m WHERE m.ns = {pNs}"); // fixed text: SQL
                    AddParameter(command, pNs, DbType.String, ns);
                    if (filter.KeyPrefix.Length > 0)
                    {
                        string pLow = dialect.ParameterName("plo");
                        string pHigh = dialect.ParameterName("phi");
                        sql.Append(CultureInfo.InvariantCulture, $" AND m.k >= {pLow} AND m.k < {pHigh}");
                        AddParameter(command, pLow, DbType.String, filter.KeyPrefix);
                        AddParameter(command, pHigh, DbType.String, PrefixUpperBound(filter.KeyPrefix));
                    }

                    if (page.AfterKey is not null)
                    {
                        string pAfter = dialect.ParameterName("after");
                        sql.Append(CultureInfo.InvariantCulture, $" AND m.k > {pAfter}");
                        AddParameter(command, pAfter, DbType.String, page.AfterKey);
                    }

                    int i = 0;
                    foreach (KeyValuePair<string, string> condition in filter.IndexEquals)
                    {
                        if (condition.Key is null || condition.Value is null)
                        {
                            throw new ArgumentException(SqlStorageMessages.IndexFilterValuesNull.CurrentValue, nameof(filter));
                        }

                        string pf = dialect.ParameterName(string.Create(CultureInfo.InvariantCulture, $"f{i}"));
                        string pv = dialect.ParameterName(string.Create(CultureInfo.InvariantCulture, $"v{i}"));
                        sql.Append(CultureInfo.InvariantCulture, $" AND EXISTS (SELECT 1 FROM kg_meta_index x WHERE x.ns = m.ns AND x.k = m.k AND x.field = {pf} AND x.value = {pv})"); // fixed text: SQL
                        AddParameter(command, pf, DbType.String, condition.Key);
                        AddParameter(command, pv, DbType.String, condition.Value);
                        i++;
                    }

                    string pLimit = dialect.ParameterName("lim");
                    sql.Append(" ORDER BY m.k ").Append(dialect.LimitClause(pLimit)); // fixed text: SQL
                    AddParameter(command, pLimit, DbType.Int64, (long)page.Limit);
#pragma warning disable CA2100 // SQL text is assembled from constants and dialect placeholders only; all values are bound parameters.
                    command.CommandText = sql.ToString();
#pragma warning restore CA2100

                    List<MetaEntry> entries = new();
                    DbDataReader reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                    await using (reader.ConfigureAwait(false))
                    {
                        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                        {
                            MetaKey key = new(partition, reader.GetString(0));
                            entries.Add(ReadEntry(reader, key, firstColumn: 1));
                        }
                    }

                    if (Logger.IsEnabled(LogLevel.Trace))
                    {
                        string names = string.Join(",", filter.IndexEquals.Select(c => c.Key));
                        Logger.LogSqlQueryIndex(ns, filter.KeyPrefix, page.AfterKey ?? string.Empty, names, page.Limit, entries.Count, ElapsedMs(start));
                    }

                    return entries;
                }
            }
        }
        catch (DbException ex) when (dialect.IsTransient(ex))
        {
            throw Unavailable(ex, "query-index", ns, start);
        }
    }
}
