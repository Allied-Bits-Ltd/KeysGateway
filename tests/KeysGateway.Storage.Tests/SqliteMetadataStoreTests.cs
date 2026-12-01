using KeysGateway.Storage.Sqlite;
using Microsoft.Data.Sqlite;

namespace KeysGateway.Storage.Tests;

public sealed class SqliteMetadataStoreTests : MetadataStoreContractTests
{
    private readonly string directory = Path.Combine(Path.GetTempPath(), "kg-storage-tests", Guid.NewGuid().ToString("N"));
    private readonly List<SqliteMetadataStore> stores = new();

    private string DatabasePath => Path.Combine(directory, "meta.db");

    [Fact]
    public void Capabilities_are_single_writer_production_grade()
    {
        Assert.Equal(new MetadataStoreCapabilities("sqlite", MultiWriter: false, IsProductionGrade: true), Store.Capabilities);
    }

    [Fact]
    public async Task Database_uses_wal_and_schema_is_idempotent()
    {
        SqliteMetadataStore store = (SqliteMetadataStore)Store;
        await store.EnsureSchemaAsync(Ct);
        await store.EnsureSchemaAsync(Ct);

        Assert.Equal("wal", await ScalarAsync(DatabasePath, "PRAGMA journal_mode"));
        Assert.Equal(1L, await ScalarAsync(DatabasePath, "SELECT MAX(version) FROM kg_schema"));
        Assert.Equal(1L, await ScalarAsync(DatabasePath, "SELECT COUNT(*) FROM kg_schema"));
    }

    [Fact]
    public async Task Newer_schema_is_refused()
    {
        await ScalarAsync(DatabasePath, "INSERT INTO kg_schema (version) VALUES (99)");
        await Assert.ThrowsAsync<InvalidOperationException>(() => ((SqliteMetadataStore)Store).EnsureSchemaAsync(Ct));
    }

    [Fact]
    public async Task An_existing_database_is_backed_up_before_a_schema_upgrade()
    {
        MetaKey key = new(PartitionA, "obj:before-upgrade");
        await Store.TryInsertAsync(key, Doc("v1 data"), Ct);
        Assert.Null(((SqliteMetadataStore)Store).PreMigrationBackupPath); // a fresh database needs no backup
        ((SqliteMetadataStore)Store).Dispose();

        // The same file opened by "newer software" whose schema has a version 2.
        using SqliteMetadataStore upgraded = new(new SqliteMetadataStoreOptions { Path = DatabasePath }, new NextVersionDialect(new SqliteDialect(5000)));
        await upgraded.EnsureSchemaAsync(Ct);

        string backup = upgraded.PreMigrationBackupPath!;
        Assert.True(File.Exists(backup));
        Assert.StartsWith(DatabasePath + ".pre-schema-v2-", backup, StringComparison.Ordinal);
        Assert.Equal(1L, await ScalarAsync(backup, "SELECT MAX(version) FROM kg_schema"));
        Assert.Equal(1L, await ScalarAsync(backup, "SELECT COUNT(*) FROM kg_meta WHERE k = 'obj:before-upgrade'"));
        Assert.Equal(2L, await ScalarAsync(DatabasePath, "SELECT MAX(version) FROM kg_schema"));
        Assert.Equal(1L, await ScalarAsync(DatabasePath, "SELECT COUNT(*) FROM kg_upgrade_probe"));

        // Running it again finds nothing to upgrade and takes no second backup.
        using SqliteMetadataStore again = new(new SqliteMetadataStoreOptions { Path = DatabasePath }, new NextVersionDialect(new SqliteDialect(5000)));
        await again.EnsureSchemaAsync(Ct);
        Assert.Null(again.PreMigrationBackupPath);
    }

    [Fact]
    public async Task Data_persists_across_store_instances()
    {
        MetaKey key = new(PartitionA, "obj:persist");
        await Store.TryInsertAsync(key, Doc("persisted", ("kind", "key")), Ct);
        ((SqliteMetadataStore)Store).Dispose();

        SqliteMetadataStore reopened = await OpenAsync(DatabasePath);
        MetaEntry? entry = await reopened.GetAsync(key, Ct);
        Assert.Equal("persisted", Text(entry));
        Assert.Equal("key", entry!.Document.Index["kind"]);
        Assert.Null(await reopened.TryInsertAsync(key, Doc("again"), Ct));
    }

    [Fact]
    public async Task Two_store_instances_on_one_file_serialize_compare_and_swap()
    {
        SqliteMetadataStore first = (SqliteMetadataStore)Store;
        SqliteMetadataStore second = await OpenAsync(DatabasePath);
        MetaKey key = new(PartitionA, "counter:shared");
        await first.TryInsertAsync(key, Doc("0"), Ct);
        const int writers = 50;

        long[] versions = await Task.WhenAll(
            Enumerable.Range(0, writers).Select(i => Task.Run(() => IncrementAsync(i % 2 == 0 ? first : second, key), Ct)));

        Assert.Equal(Enumerable.Range(2, writers).Select(v => (long)v), versions.Order());
        Assert.Equal("50", Text(await second.GetAsync(key, Ct)));
        Assert.Equal("50", Text(await first.GetAsync(key, Ct)));
    }

    [Fact]
    public async Task Backup_produces_a_readable_database()
    {
        for (int i = 0; i < 10; i++)
        {
            await Store.TryInsertAsync(new MetaKey(PartitionA, $"obj:{i}"), Doc($"body{i}", ("kind", "key")), Ct);
        }

        string backupPath = Path.Combine(directory, "backup.db");
        await ((SqliteMetadataStore)Store).BackupToAsync(backupPath, Ct);
        await Store.TryInsertAsync(new MetaKey(PartitionA, "obj:after-backup"), Doc("late"), Ct);

        SqliteMetadataStore restored = await OpenAsync(backupPath);
        Assert.Equal("body3", Text(await restored.GetAsync(new MetaKey(PartitionA, "obj:3"), Ct)));
        Assert.Null(await restored.GetAsync(new MetaKey(PartitionA, "obj:after-backup"), Ct));
        List<MetaEntry> all = new();
        await foreach (MetaEntry entry in restored.QueryAsync(PartitionA, new MetaFilter("obj:", new Dictionary<string, string> { ["kind"] = "key" }), new MetaPage(null, 100), Ct))
        {
            all.Add(entry);
        }

        Assert.Equal(10, all.Count);
        await Assert.ThrowsAsync<ArgumentException>(() => ((SqliteMetadataStore)Store).BackupToAsync(DatabasePath, Ct));
    }

    [Fact]
    public void Unc_paths_are_rejected()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "UNC paths exist only on Windows.");
        ArgumentException ex = Assert.Throws<ArgumentException>(() => new SqliteMetadataStore(new SqliteMetadataStoreOptions { Path = @"\\server\share\kg\meta.db" }));
        Assert.Contains("local disk", ex.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new SqliteMetadataStore(new SqliteMetadataStoreOptions { Path = @"\\?\UNC\server\share\meta.db" }));
        Assert.False(SqlitePathGuard.IsNetworkPath(DatabasePath));
    }

    [Fact]
    public void Invalid_options_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => new SqliteMetadataStore(new SqliteMetadataStoreOptions { Path = " " }));
        Assert.Throws<ArgumentException>(() => new SqliteMetadataStore(new SqliteMetadataStoreOptions { Path = ":memory:" }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SqliteMetadataStore(new SqliteMetadataStoreOptions { Path = DatabasePath, BusyTimeoutMilliseconds = -1 }));
    }

    protected override async ValueTask<IMetadataStore> CreateStoreAsync()
    {
        Directory.CreateDirectory(directory);
        return await OpenAsync(DatabasePath);
    }

    protected override ValueTask DisposeStoresAsync()
    {
        foreach (SqliteMetadataStore store in stores)
        {
            store.Dispose();
        }

        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: a lingering handle must not fail the test.
        }

        return ValueTask.CompletedTask;
    }

    private static async Task<object?> ScalarAsync(string path, string sql)
    {
        await using SqliteConnection connection = new(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        await connection.OpenAsync(Ct);
        await using SqliteCommand command = connection.CreateCommand();
#pragma warning disable CA2100 // Test-only helper; SQL text is a constant supplied by the test.
        command.CommandText = sql;
#pragma warning restore CA2100
        return await command.ExecuteScalarAsync(Ct);
    }

    private async Task<SqliteMetadataStore> OpenAsync(string path)
    {
        SqliteMetadataStore store = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        stores.Add(store);
        return store;
    }

    /// <summary>The SQLite dialect plus a version 2 migration, as a newer release would ship it.</summary>
    private sealed class NextVersionDialect(Sql.ISqlDialect inner) : Sql.ISqlDialect
    {
        public MetadataStoreCapabilities Capabilities => inner.Capabilities;

        public int LatestSchemaVersion => 2;

        public string CreateSchemaTableSql => inner.CreateSchemaTableSql;

        public IReadOnlyList<string> GetMigrationStatements(int targetVersion)
            => targetVersion == 2 ? ["CREATE TABLE kg_upgrade_probe (x INTEGER)", "INSERT INTO kg_upgrade_probe VALUES (1)"] : inner.GetMigrationStatements(targetVersion);

        public string ParameterName(string name) => inner.ParameterName(name);

        public string LimitClause(string limitParameter) => inner.LimitClause(limitParameter);

        public bool IsDuplicateKey(System.Data.Common.DbException exception) => inner.IsDuplicateKey(exception);

        public bool IsTransient(System.Data.Common.DbException exception) => inner.IsTransient(exception);

        public Task InitializeDatabaseAsync(System.Data.Common.DbConnection connection, CancellationToken cancellationToken) => inner.InitializeDatabaseAsync(connection, cancellationToken);

        public Task ConfigureConnectionAsync(System.Data.Common.DbConnection connection, CancellationToken cancellationToken) => inner.ConfigureConnectionAsync(connection, cancellationToken);

        public Task<System.Data.Common.DbTransaction> BeginWriteTransactionAsync(System.Data.Common.DbConnection connection, CancellationToken cancellationToken)
            => inner.BeginWriteTransactionAsync(connection, cancellationToken);
    }
}
