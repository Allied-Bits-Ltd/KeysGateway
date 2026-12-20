using KeysGateway.Server.Configuration;
using KeysGateway.TestUtilities;

using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>
/// Start-up checks of the host: a log file that would write over a file the gateway keeps, SQLite stores that cannot be
/// opened, and the owner of secret files.
/// </summary>
public sealed class StartupChecksTests : IDisposable
{
    private const string DevKeyVariable = "KG_TEST_STARTUP_DEV_KEY";
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-startup-" + Guid.NewGuid().ToString("N"));
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal)
    {
        [DevKeyVariable] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i * 11)).ToArray()),
    };

    public StartupChecksTests() => Directory.CreateDirectory(dir);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("data/meta.db", "MetadataStores:meta")] // the database itself
    [InlineData("data/meta.db-wal", "MetadataStores:meta")] // SQLite's write-ahead log
    [InlineData("data/material.db-shm", "Backends:local")] // SQLite's shared-memory file
    [InlineData("data/material.db-journal", "Backends:local")]
    [InlineData("data/backups/gateway.log", "Backends:local")] // inside a backup folder
    [InlineData("certs/server.pem", "Vault:CertificatePath")]
    [InlineData("certs/server.key", "Vault:CertificateKeyPath")]
    [InlineData("certs/kmip.pem", "Kmip:CertificatePath")]
    [InlineData("certs/ca.pem", "Kmip:TrustedClientCaPaths")]
    [InlineData("certs/azure.pem", "Backends:local")]
    [InlineData("certs/syslog-ca.pem", "Logging:Syslog:CaFile")]
    [InlineData("certs/rolled.log", "Kmip:CertificateKeyPath")] // rolls over onto certs/rolled.2.log
    [InlineData("pepper", "Vault:TokenPepperFile")]
    [InlineData("appsettings.json", "appsettings*.json")]
    [InlineData("appsettings.Production.json", "appsettings*.json")]
    [InlineData("conf/settings.ini", "settings.ini")] // a configuration file under another name
    public void A_log_file_that_is_or_rolls_over_onto_a_kept_file_is_refused(string logPath, string named)
    {
        string error = Assert.Single(HostSettings.ValidateLogPath(Configuration(logPath), KeptFiles(), dir));
        Assert.StartsWith("Logging:File:Path: the log file '" + logPath + "' would write over", error, StringComparison.Ordinal);
        Assert.Contains(named, error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("logs/gateway.log")]
    [InlineData("data/meta.log")] // next to a database, under another name
    [InlineData("certs/server.pem.log")] // rolls over to server.pem.1.log, not onto server.pem
    [InlineData("pepper.log")]
    public void A_log_file_beside_the_kept_files_is_accepted(string logPath)
        => Assert.Empty(HostSettings.ValidateLogPath(Configuration(logPath), KeptFiles(), dir));

    [Fact]
    public async Task A_corrupt_sqlite_database_is_a_configuration_error_that_names_the_store()
    {
        // A file that is not a database: a start-up error with a clear message, not a crash with a stack trace.
        await File.WriteAllTextAsync(Path.Combine(dir, "material.db"), new string('x', 8192), Ct);
        await File.WriteAllTextAsync(Path.Combine(dir, "meta.db"), new string('y', 8192), Ct);
        using CollectingLoggerFactory logs = new();
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(Config(Path.Combine(dir, "meta.db")), env.GetValueOrDefault, Ct, checkHealth: false, loggers: logs));

        Assert.False(ex.Retryable);
        Assert.StartsWith("Invalid KeysGateway configuration:", ex.Message, StringComparison.Ordinal);
        Assert.Contains(ex.Errors, e => e == "Backends:local:Store: cannot open the SQLite database: SQLite error 26 (file is not a database)");
        Assert.Contains(ex.Errors, e => e == "MetadataStores:meta: cannot open the SQLite database: SQLite error 26 (file is not a database)");
        CollectingLoggerFactory.LogEntry rejected = Assert.Single(logs.Entries, e => e.EventId == 5326);
        Assert.Equal(LogLevel.Debug, rejected.Level);
    }

    [Fact]
    public async Task A_locked_sqlite_database_is_a_start_up_failure_that_a_restart_may_fix()
    {
        // Another process holds the database: the next start may find it free, so this is no configuration error.
        string material = Path.Combine(dir, "material.db");
        await using SqliteConnection holder = new(new SqliteConnectionStringBuilder { DataSource = material, Pooling = false }.ToString());
        await holder.OpenAsync(Ct);
        await using (SqliteCommand lockIt = holder.CreateCommand())
        {
            lockIt.CommandText = "PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE; CREATE TABLE held (a INTEGER);";
            await lockIt.ExecuteNonQueryAsync(Ct);
        }

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(Config(metadataPath: null), env.GetValueOrDefault, Ct, checkHealth: false));

        Assert.True(ex.Retryable);
        Assert.StartsWith("KeysGateway could not start; a later start may succeed", ex.Message, StringComparison.Ordinal);
        string error = Assert.Single(ex.Errors);
        Assert.StartsWith("Backends:local:Store: cannot open the SQLite database: SQLite error 5 (", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_retryable_problem_with_a_configuration_error_is_a_configuration_error()
    {
        string material = Path.Combine(dir, "material.db");
        await using SqliteConnection holder = new(new SqliteConnectionStringBuilder { DataSource = material, Pooling = false }.ToString());
        await holder.OpenAsync(Ct);
        await using (SqliteCommand lockIt = holder.CreateCommand())
        {
            lockIt.CommandText = "PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE; CREATE TABLE held (a INTEGER);";
            await lockIt.ExecuteNonQueryAsync(Ct);
        }

        await File.WriteAllTextAsync(Path.Combine(dir, "meta.db"), new string('y', 8192), Ct);
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(Config(Path.Combine(dir, "meta.db")), env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.False(ex.Retryable);
        Assert.Equal(2, ex.Errors.Count);
    }

    [Fact]
    public void A_file_owned_by_another_user_than_the_gateways_account_or_root_is_foreign()
    {
        Assert.True(UnixFileOwner.IsForeign(1001, 1000));
        Assert.False(UnixFileOwner.IsForeign(1000, 1000));
        Assert.False(UnixFileOwner.IsForeign(0, 1000)); // root
        Assert.True(UnixFileOwner.IsForeign(1000, 0)); // a gateway run as root, a file of a user
        Assert.False(UnixFileOwner.IsForeign(null, 1000)); // unknown: nothing to say
        Assert.False(UnixFileOwner.IsForeign(1001, null));
        Assert.Null(SecretFiles.OwnerWarning("pepper", null));
    }

    [Fact]
    public void The_owner_of_a_secret_file_is_read_from_the_open_file_on_linux()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Not executed: the file owner is checked on Linux only.");
            return;
        }

        string pepper = Path.Combine(dir, "pepper");
        SecretFiles.WriteNew(pepper, Convert.ToBase64String(new byte[32]));
        uint? current = UnixFileOwner.CurrentUser();
        Assert.NotNull(current);
        using (Microsoft.Win32.SafeHandles.SafeFileHandle handle = File.OpenHandle(pepper))
        {
            Assert.Equal(current, UnixFileOwner.Of(handle)); // a file this process created is its own
        }

        using (Microsoft.Win32.SafeHandles.SafeFileHandle handle = File.OpenHandle("/etc/passwd"))
        {
            Assert.Equal(0u, UnixFileOwner.Of(handle)); // a file of root
        }

        // Its own file, mode 0600: no warning.
        Assert.NotNull(SecretFiles.ReadSecret(pepper, out string? error, out string? warning));
        Assert.Null(error);
        Assert.Null(warning);

        // A file of another user (not root) gives the warning, naming the file and the user IDs, never the content.
        uint other = current == 0 ? 65534 : current.Value + 1;
        string? foreign = SecretFiles.OwnerWarning(pepper, other);
        Assert.NotNull(foreign);
        Assert.Contains(pepper, foreign, StringComparison.Ordinal);
        Assert.Contains("ID " + other.ToString(System.Globalization.CultureInfo.InvariantCulture), foreign, StringComparison.Ordinal);
        Assert.Null(SecretFiles.OwnerWarning(pepper, 0));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(dir, recursive: true);
    }

    private IConfigurationRoot Configuration(string logPath)
    {
        Directory.CreateDirectory(Path.Combine(dir, "conf"));
        File.WriteAllText(Path.Combine(dir, "conf", "settings.ini"), "a=b");
        return new ConfigurationBuilder()
            .SetBasePath(dir)
            .AddJsonFile("appsettings.json", optional: true)
            .AddIniFile(Path.Combine("conf", "settings.ini"), optional: true)
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Logging:File:Path"] = logPath,
                ["Logging:Syslog:CaFile"] = Path.Combine(dir, "certs", "syslog-ca.pem"),
            })
            .Build();
    }

    // Paths as the binding resolves them (absolute, under the content root).
    private GatewayConfiguration KeptFiles()
    {
        string data = Path.Combine(dir, "data");
        string certs = Path.Combine(dir, "certs");
        GatewayConfiguration config = new();
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "Sqlite", Path = Path.Combine(data, "meta.db") };
        config.Backends["local"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(data, "material.db"), BackupDirectory = Path.Combine(data, "backups") },
            AzureCredential = new AzureCredentialConfiguration { CertificatePath = Path.Combine(certs, "azure.pem") },
        };
        config.Vault.CertificatePath = Path.Combine(certs, "server.pem");
        config.Vault.CertificateKeyPath = Path.Combine(certs, "server.key");
        config.Vault.TokenPepperFile = Path.Combine(dir, "pepper");
        config.Kmip.CertificatePath = Path.Combine(certs, "kmip.pem");
        config.Kmip.CertificateKeyPath = Path.Combine(certs, "rolled.2.log");
        config.Kmip.TrustedClientCaPaths.Add(Path.Combine(certs, "ca.pem"));
        return config;
    }

    private GatewayConfiguration Config(string? metadataPath)
    {
        GatewayConfiguration config = new() { Mode = "Development" };
        config.MetadataStores["meta"] = metadataPath is null
            ? new MetadataStoreConfiguration { Type = "InMemory" }
            : new MetadataStoreConfiguration { Type = "Sqlite", Path = metadataPath };
        config.Backends["local"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(dir, "material.db"), AcknowledgeSingleCopy = true },
            Protector = new ProtectorConfiguration { Type = "Development", DevelopmentKeyEnvironmentVariable = DevKeyVariable },
        };
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Kmip.Enabled = false;
        config.Vault.Enabled = false;
        return config;
    }
}
