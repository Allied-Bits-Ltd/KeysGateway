using System.Diagnostics;
using System.Globalization;
using KeysGateway.Storage.Sql;
using KeysGateway.Storage.Sqlite.Translations;
using Microsoft.Data.Sqlite;

namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// The SQLite <see cref="IMetadataStore"/>: production grade for a single host (several processes on the same host may
/// share the file), with WAL journaling, <c>synchronous=FULL</c> and <c>BEGIN IMMEDIATE</c> write transactions.
/// </summary>
/// <remarks>
/// The database file must be on a local disk. The constructor refuses paths it recognizes as network file systems
/// (UNC paths and mapped network drives on Windows, NFS/SMB mounts on Linux); this check is best effort.
/// Use <see cref="OpenAsync"/>, or call <see cref="SqlMetadataStore.EnsureSchemaAsync"/> before first use.
/// </remarks>
public sealed class SqliteMetadataStore : SqlMetadataStore, IDisposable
{
    private const string StoreKind = "metadata";

    private readonly string connectionString;
    private readonly string databasePath;
    private readonly int busyTimeoutMilliseconds;

    /// <summary>Initializes a new instance of the <see cref="SqliteMetadataStore"/> class.</summary>
    /// <param name="options">The options.</param>
    /// <exception cref="ArgumentException">The path is empty or on a network file system.</exception>
    public SqliteMetadataStore(SqliteMetadataStoreOptions options)
        : this(ResolvePath(options), options.BusyTimeoutMilliseconds, new SqliteDialect(options.BusyTimeoutMilliseconds), options.Logger)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SqliteMetadataStore"/> class with another dialect (tests).</summary>
    /// <param name="options">The options.</param>
    /// <param name="dialect">The dialect.</param>
    internal SqliteMetadataStore(SqliteMetadataStoreOptions options, ISqlDialect dialect)
        : this(ResolvePath(options), options.BusyTimeoutMilliseconds, dialect, options.Logger)
    {
    }

    private SqliteMetadataStore(string fullPath, int busyTimeoutMilliseconds, ISqlDialect dialect, Microsoft.Extensions.Logging.ILogger logger)
        : this(fullPath, BuildConnectionString(fullPath, busyTimeoutMilliseconds), busyTimeoutMilliseconds, dialect, logger)
    {
    }

    private SqliteMetadataStore(string fullPath, string connectionString, int busyTimeoutMilliseconds, ISqlDialect dialect, Microsoft.Extensions.Logging.ILogger logger)
        : base(() => new SqliteConnection(connectionString), dialect, logger)
    {
        this.connectionString = connectionString;
        this.busyTimeoutMilliseconds = busyTimeoutMilliseconds;
        databasePath = fullPath;
    }

    /// <summary>Gets the absolute path of the database file.</summary>
    public string DatabasePath => databasePath;

    /// <summary>Creates a store and ensures its schema is up to date.</summary>
    /// <param name="options">The options.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The store.</returns>
    public static async Task<SqliteMetadataStore> OpenAsync(SqliteMetadataStoreOptions options, CancellationToken cancellationToken)
    {
        SqliteMetadataStore store = new(options);
        try
        {
            long start = Stopwatch.GetTimestamp();
            store.Logger.LogSqliteOpening(StoreKind, store.DatabasePath, store.busyTimeoutMilliseconds);
            OwnerOnlyFiles.CreateIfMissing(store.DatabasePath); // owner-only from the first byte
            await store.EnsureSchemaAsync(cancellationToken).ConfigureAwait(false);
            OwnerOnlyFiles.Restrict(store.DatabasePath);
            store.Logger.LogSqliteOpened(StoreKind, store.DatabasePath, ElapsedMs(start));
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Copies the live database to a file with the SQLite online backup API. The result is a consistent snapshot.
    /// </summary>
    /// <param name="destinationPath">The backup file path. It must not exist; the file is created readable by its owner only.</param>
    /// <param name="cancellationToken">A cancellation token (checked before the copy starts).</param>
    /// <returns>A task.</returns>
    /// <exception cref="IOException">The destination already exists.</exception>
    public async Task BackupToAsync(string destinationPath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        string destination = Path.GetFullPath(destinationPath);
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(destination, databasePath, comparison))
        {
            throw new ArgumentException(SqliteStorageMessages.BackupDestinationIsDatabase.CurrentValue, nameof(destinationPath));
        }

        OwnerOnlyFiles.CreateEmpty(destination); // owner-only, and fails if anything (even a dangling link) is there

        long start = Stopwatch.GetTimestamp();
        Logger.LogSqliteBackupStarted(StoreKind, databasePath, destination);
        try
        {
            SqliteConnection source = (SqliteConnection)await OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using (source.ConfigureAwait(false))
            {
                SqliteConnectionStringBuilder builder = new()
                {
                    DataSource = destination,
                    Mode = SqliteOpenMode.ReadWriteCreate,
                    Pooling = false,
                };
                SqliteConnection target = new(builder.ToString());
                await using (target.ConfigureAwait(false))
                {
                    await target.OpenAsync(cancellationToken).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    await Task.Run(() => source.BackupDatabase(target), cancellationToken).ConfigureAwait(false);
                }
            }

            Logger.LogSqliteBackupFinished(StoreKind, databasePath, destination, ElapsedMs(start), new FileInfo(destination).Length);
        }
        catch (SqliteException ex) when (Dialect.IsTransient(ex))
        {
            Logger.LogSqliteBusy(StoreKind, databasePath, "backup", ex.SqliteErrorCode, ElapsedMs(start), busyTimeoutMilliseconds);
            throw new StorageUnavailableException(SqliteStorageMessages.MetadataDatabaseUnavailable.CurrentValue, ex);
        }
    }

    /// <summary>
    /// Gets the path of the backup taken before the last schema upgrade, or <see langword="null"/> if none was needed.
    /// </summary>
    public string? PreMigrationBackupPath { get; private set; }

    /// <summary>Releases pooled connections to the database file.</summary>
    public void Dispose()
    {
        using SqliteConnection connection = new(connectionString);
        SqliteConnection.ClearPool(connection);
    }

    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"SqliteMetadataStore({databasePath})");

    /// <inheritdoc/>
    protected override async Task BeforeMigrationAsync(int fromVersion, int toVersion, CancellationToken cancellationToken)
    {
        string backup = string.Create(CultureInfo.InvariantCulture, $"{databasePath}.pre-schema-v{toVersion}-{DateTimeOffset.UtcNow:yyyyMMdd'T'HHmmss'Z'}.bak");
        Logger.LogSqlitePreMigrationBackup(databasePath, fromVersion, toVersion);
        await BackupToAsync(backup, cancellationToken).ConfigureAwait(false);
        PreMigrationBackupPath = backup;
    }

    private static double ElapsedMs(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);

    private static string ResolvePath(SqliteMetadataStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Path))
        {
            throw new ArgumentException(SqliteStorageMessages.DatabasePathRequired.CurrentValue, nameof(options));
        }

        if (options.BusyTimeoutMilliseconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.BusyTimeoutMilliseconds, SqliteStorageMessages.BusyTimeoutNegative.CurrentValue);
        }

        if (options.Path.StartsWith(':') || options.Path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(SqliteStorageMessages.PathNotDatabaseFile.CurrentValue, nameof(options));
        }

        string fullPath = Path.GetFullPath(options.Path);
        SqlitePathGuard.EnsureLocal(fullPath);
        return fullPath;
    }

    private static string BuildConnectionString(string fullPath, int busyTimeoutMilliseconds)
    {
        SqliteConnectionStringBuilder builder = new()
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,

            // Microsoft.Data.Sqlite also retries SQLITE_BUSY until the command timeout; align it with the busy
            // timeout (whole seconds, at least 1, since 0 would mean "wait forever").
            DefaultTimeout = Math.Max(1, (int)Math.Ceiling(busyTimeoutMilliseconds / 1000.0)),
        };
        return builder.ToString();
    }
}
