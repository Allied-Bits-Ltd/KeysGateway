using KeysGateway.Server.Admin;
using KeysGateway.Server.Configuration;
using KeysGateway.Storage.Sqlite;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Server.Tests;

/// <summary>Hardening tests for the host and storage: risky settings, backup naming and pruning, report files and
/// file permissions.</summary>
public sealed class HostHardeningTests : IDisposable
{
    private const string DevKeyVariable = "KG_TEST_HARDENING_DEV_KEY";
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-hardening-" + Guid.NewGuid().ToString("N"));
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal)
    {
        [DevKeyVariable] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i * 5)).ToArray()),
    };

    public HostHardeningTests() => Directory.CreateDirectory(dir);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Risky_settings_are_refused_at_start_up()
    {
        GatewayConfiguration config = Config();
        config.Backends["second"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(dir, "material2.db"), AcknowledgeSingleCopy = true, BackupDirectory = Path.Combine(dir, "backups") },
            Protector = new ProtectorConfiguration { Type = "Development", DevelopmentKeyEnvironmentVariable = DevKeyVariable },
        };
        ProtectorConfiguration aws = new() { Type = "AwsKms", Region = "eu-central-1", KeyId = "alias/kek" };
        aws.AllowedKeyArns.Add("alias/old-kek");
        config.Backends["aws"] = new BackendConfiguration { Store = new MaterialStoreConfiguration { Type = "InMemory" }, Protector = aws };
        config.Kmip.Enabled = true;
        config.Kmip.RevocationMode = "Sometimes";
        config.Vault.Enabled = true;
        config.Vault.Url = "http://gateway.example:8200";
        config.Health.Url = "http://127.0.0.1:8200";
        config.Namespaces["pg-a"].RootKeyCheck = "ABCDEF";

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.Contains("BackupDirectory is used by another SqliteMaterial backend", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip: RevocationMode", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("AllowedKeyArns must contain full KMS key ARNs", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault: Url must use an IP address", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Namespaces:pg-a:RootKeyCheck must be", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_health_endpoint_needs_its_own_port()
    {
        GatewayConfiguration config = Config();
        config.Vault.Enabled = true;
        config.Vault.Url = "http://127.0.0.1:18300";
        config.Health.Url = "http://127.0.0.1:18300";
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.Contains("different port from the Vault API", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Scheduled_backups_are_named_per_backend_and_prune_only_their_own_files()
    {
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            SqliteMaterialBackup backup = Assert.Single(runtime.Backups) with { Retention = 1 };
            string other = Path.Combine(backup.Directory, "material-other-20260101T000000Z.db");
            string manual = Path.Combine(backup.Directory, "admin-material-local-20260101T000000Z.db");
            Directory.CreateDirectory(backup.Directory);
            await File.WriteAllTextAsync(other, "x", Ct);
            await File.WriteAllTextAsync(manual, "x", Ct);

            string first = await SqliteMaterialBackupService.BackupOnceAsync(backup, DateTimeOffset.Parse("2026-11-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture), Ct);
            string second = await SqliteMaterialBackupService.BackupOnceAsync(backup, DateTimeOffset.Parse("2026-11-30T10:00:01Z", System.Globalization.CultureInfo.InvariantCulture), Ct);
            Assert.StartsWith("material-local-", Path.GetFileName(second), StringComparison.Ordinal);
            Assert.False(File.Exists(first)); // retention 1: the older scheduled backup of this backend is pruned
            Assert.True(File.Exists(second));
            Assert.True(File.Exists(other)); // another backend's file is never touched
            Assert.True(File.Exists(manual)); // neither is an admin backup
            Assert.False(SqliteMaterialBackupService.IsScheduledName("material-local-backup-copy.db", "local"));
        }
        finally
        {
            foreach (IDisposable d in runtime.Disposables)
            {
                d.Dispose();
            }
        }
    }

    [Fact]
    public async Task Admin_reports_never_overwrite_files()
    {
        string existing = Path.Combine(dir, "check.json");
        await File.WriteAllTextAsync(existing, "keep me", Ct);
        using StringWriter output = new();
        using StringWriter error = new();
        int code = await AdminCommands.RunAsync(["check", "--json", existing], Config(), env.GetValueOrDefault, output, error, NullLoggerFactory.Instance, Ct);
        Assert.Equal(AdminCommands.Usage, code);
        Assert.Equal("keep me", await File.ReadAllTextAsync(existing, Ct));

        string onStore = Path.Combine(dir, "material.db");
        code = await AdminCommands.RunAsync(["check", "--json", onStore + ".json"], Config(), env.GetValueOrDefault, output, error, NullLoggerFactory.Instance, Ct);
        Assert.Equal(AdminCommands.Usage, code);
        Assert.Contains("configured database", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Databases_backups_and_reports_are_readable_by_their_owner_only()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Not executed: Unix file modes do not apply on Windows (files inherit the directory ACL).");
            return;
        }

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            string backup = await SqliteMaterialBackupService.BackupOnceAsync(Assert.Single(runtime.Backups), DateTimeOffset.UtcNow, Ct);
            string report = Path.Combine(dir, "report.json");
            await OwnerOnlyFiles.WriteNewTextAsync(report, "{}", Ct);
            foreach (string file in (string[])[Path.Combine(dir, "material.db"), backup, report])
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            }
        }
        finally
        {
            foreach (IDisposable d in runtime.Disposables)
            {
                d.Dispose();
            }
        }
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(dir, recursive: true);
    }

    private GatewayConfiguration Config()
    {
        GatewayConfiguration config = new() { Mode = "Development" };
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "InMemory" };
        config.Backends["local"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(dir, "material.db"), AcknowledgeSingleCopy = true, BackupDirectory = Path.Combine(dir, "backups") },
            Protector = new ProtectorConfiguration { Type = "Development", DevelopmentKeyEnvironmentVariable = DevKeyVariable },
        };
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Kmip.Enabled = false;
        config.Vault.Enabled = false;
        return config;
    }
}
