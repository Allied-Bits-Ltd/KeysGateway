using KeysGateway.Server.Admin;
using KeysGateway.Server.Configuration;
using KeysGateway.Storage.Sqlite;

using Microsoft.Extensions.Logging;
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
    public async Task An_empty_trusted_ca_path_is_a_configuration_error()
    {
        // An empty entry threw ArgumentException out of the composer (and out of a live reload).
        GatewayConfiguration config = Config();
        config.Kmip.Enabled = true;
        config.Kmip.TrustedClientCaPaths.Add(string.Empty);
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip:TrustedClientCaPaths", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("255")]
    [InlineData("1")]
    [InlineData("Get, Destroy")]
    [InlineData("-1")]
    public async Task Permissions_must_be_given_by_name(string permission)
    {
        // "Permissions": ["255"] granted every permission.
        GatewayConfiguration config = Config();
        config.Vault.Enabled = true;
        config.Vault.Url = "http://127.0.0.1:18301";
        config.Vault.TokenPepperEnvironmentVariable = "KG_TEST_NO_SUCH_PEPPER";
        config.Vault.Mounts.Add(new MountConfiguration { Path = "kv", Namespace = "pg-a", WritePolicy = "1" });
        TokenConfiguration token = new() { Name = "t", Namespace = "pg-a", TokenHash = new string('a', 64) };
        token.Permissions.Add(permission);
        config.Vault.Tokens.Add(token);
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.Contains("unknown permission", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("unknown write policy '1'", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Duplicate_names_and_token_hashes_and_unknown_token_mounts_are_refused()
    {
        // The first match won, and duplicates shared audit principals and rate-limit buckets.
        GatewayConfiguration config = Config();
        config.Vault.Enabled = true;
        config.Vault.Url = "http://127.0.0.1:18302";
        config.Vault.TokenPepperEnvironmentVariable = "KG_TEST_NO_SUCH_PEPPER";
        config.Vault.Mounts.Add(new MountConfiguration { Path = "kv", Namespace = "pg-a" });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "kv/", Namespace = "pg-a" });
        string hash = new('b', 64);
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "same", Namespace = "pg-a", TokenHash = hash });
        TokenConfiguration second = new() { Name = "same", Namespace = "pg-a", TokenHash = hash };
        second.Mounts.Add("nosuch");
        config.Vault.Tokens.Add(second);
        config.Vault.Tokens.Add(new TokenConfiguration { Name = " ", Namespace = "pg-a", TokenHash = new string('c', 64) });
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Tokens: the name 'same' is used more than once", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Tokens: every entry needs a name", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Mounts: the name 'kv' is used more than once", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("another token has the same TokenHash", StringComparison.Ordinal));
        Assert.DoesNotContain(ex.Errors, e => e.Contains(hash, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Development_mode_is_reported_as_a_start_up_warning()
    {
        // Development mode was silent.
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            Assert.Contains(runtime.Warnings, w => w.StartsWith("The gateway runs in Development mode (Mode)", StringComparison.Ordinal));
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_backup_directory_written_with_a_trailing_separator_still_prunes_old_backups(bool configured)
    {
        // The configured "D:\backups\" kept its separator, and each recorded backup's folder ("D:\backups") then looked
        // like another folder's: no backup was ever pruned, and copies of purged and destroyed keys stayed.
        GatewayConfiguration config = Config();
        if (configured)
        {
            config.Backends["local"].Store.BackupDirectory += Path.DirectorySeparatorChar;
        }

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            SqliteMaterialBackup backup = Assert.Single(runtime.Backups) with { Retention = 1 };
            Assert.False(Path.EndsInDirectorySeparator(backup.Directory)); // normalized where it is read
            if (!configured)
            {
                backup = backup with { Directory = backup.Directory + Path.DirectorySeparatorChar }; // and compared without it
            }

            DateTimeOffset now = DateTimeOffset.Parse("2026-11-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
            string first = await SqliteMaterialBackupService.BackupOnceAsync(backup, now, Ct);
            string second = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddHours(1), Ct);
            string third = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddHours(2), Ct);

            Assert.False(File.Exists(first));
            Assert.False(File.Exists(second));
            Assert.True(File.Exists(third));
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
    public async Task The_reconciler_sweeps_each_namespace_for_leftover_records_in_its_first_cycle()
    {
        GatewayConfiguration config = Config();
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        try
        {
            using KeysGateway.Core.Objects.ManagedObjectService objects = new(runtime.Registry, TimeProvider.System, NullLogger<KeysGateway.Core.Objects.ManagedObjectService>.Instance);
            using KeysGateway.Core.Kv.KvService kv = new(runtime.Registry, TimeProvider.System, NullLogger<KeysGateway.Core.Kv.KvService>.Instance);
            using KeysGateway.Core.Transit.TransitService transit = new(runtime.Registry, TimeProvider.System, NullLogger<KeysGateway.Core.Transit.TransitService>.Instance);
            using ReconcilerService reconciler = new(objects, kv, transit, runtime.Registry, config, logs.CreateLogger<ReconcilerService>());
            await reconciler.StartAsync(Ct);
            for (int i = 0; i < 200 && !logs.Entries.Any(e => e.EventId == 5014); i++)
            {
                await Task.Delay(25, Ct);
            }

            await reconciler.StopAsync(CancellationToken.None);

            Assert.Contains(logs.Entries, e => e.EventId == 5015 && e.Message.Contains("step sweep-leftovers in namespace pg-a", StringComparison.Ordinal));
            Assert.Contains(logs.Entries, e => e.EventId == 1616 && e.Message.Contains("Leftover sweep of pg-a", StringComparison.Ordinal));
            Assert.Contains(logs.Entries, e => e.EventId == 5016 && e.Message.Contains("namespace pg-a in 1.00:00:00 (completed)", StringComparison.Ordinal));
            Assert.Equal(TimeSpan.FromDays(1), ReconcilerService.SweepInterval);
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
    public async Task A_failing_leftover_sweep_does_not_hold_up_the_retirement_of_Transit_key_versions()
    {
        // The sweep lists the material store; a listing that keeps failing must not stop the steps before it from running
        // in every cycle, and it is retried after the retry interval, not in every cycle.
        GatewayConfiguration config = Config();
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        config.ReconcileInterval = TimeSpan.FromMilliseconds(50);
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        try
        {
            Assert.True(KeysGateway.NamespaceId.TryParse("pg-a", out KeysGateway.NamespaceId id));
            KeysGateway.Core.Objects.GatewayNamespace original = runtime.Registry.GetNamespace(id);
            KeysGateway.Core.Objects.NamespaceRegistry registry = new([original with { Material = new UnlistableMaterialStore(original.Material) }]);
            using KeysGateway.Core.Objects.ManagedObjectService objects = new(registry, TimeProvider.System, NullLogger<KeysGateway.Core.Objects.ManagedObjectService>.Instance);
            using KeysGateway.Core.Kv.KvService kv = new(registry, TimeProvider.System, NullLogger<KeysGateway.Core.Kv.KvService>.Instance);
            using KeysGateway.Core.Transit.TransitService transit = new(registry, TimeProvider.System, NullLogger<KeysGateway.Core.Transit.TransitService>.Instance);
            using ReconcilerService reconciler = new(objects, kv, transit, registry, config, logs.CreateLogger<ReconcilerService>());
            await reconciler.StartAsync(Ct);
            for (int i = 0; i < 400 && logs.Entries.Count(e => e.EventId == 5014) < 4; i++)
            {
                await Task.Delay(25, Ct);
            }

            await reconciler.StopAsync(CancellationToken.None);

            int cycles = logs.Entries.Count(e => e.EventId == 5014);
            Assert.True(cycles >= 4, $"only {cycles} cycles ran");
            Assert.True(logs.Entries.Count(e => e.EventId == 5015 && e.Message.Contains("step retire-transit in namespace pg-a", StringComparison.Ordinal)) >= cycles);
            Assert.DoesNotContain(logs.Entries, e => e.EventId is 5002 or 5012);
            KeysGateway.TestUtilities.CollectingLoggerFactory.LogEntry failed = Assert.Single(logs.Entries, e => e.EventId == 5006);
            Assert.Equal(LogLevel.Warning, failed.Level);
            Assert.Contains("namespace pg-a", failed.Message, StringComparison.Ordinal);
            Assert.Contains("StorageUnavailableException", failed.Message, StringComparison.Ordinal);
            Assert.Contains("01:00:00", failed.Message, StringComparison.Ordinal);
            KeysGateway.TestUtilities.CollectingLoggerFactory.LogEntry scheduled = Assert.Single(logs.Entries, e => e.EventId == 5016);
            Assert.Equal(LogLevel.Debug, scheduled.Level);
            Assert.Contains("(failed)", scheduled.Message, StringComparison.Ordinal);
            Assert.Equal(TimeSpan.FromHours(1), ReconcilerService.SweepRetryInterval);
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
    public async Task Future_dated_backup_names_do_not_make_retention_delete_the_real_backups()
    {
        // Names sorted after the real ones were counted first, so planted
        // material-<backend>-2099...Z.db files made pruning delete every genuine backup.
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            SqliteMaterialBackup backup = Assert.Single(runtime.Backups) with { Retention = 2 };
            Directory.CreateDirectory(backup.Directory);
            string planted = Path.Combine(backup.Directory, $"material-{backup.Backend}-20991231T235959Z.db");
            await File.WriteAllTextAsync(planted, "x", Ct);

            string first = await SqliteMaterialBackupService.BackupOnceAsync(backup, DateTimeOffset.Parse("2026-11-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture), Ct);
            string second = await SqliteMaterialBackupService.BackupOnceAsync(backup, DateTimeOffset.Parse("2026-11-30T10:00:01Z", System.Globalization.CultureInfo.InvariantCulture), Ct);
            Assert.True(File.Exists(first));
            Assert.True(File.Exists(second));
            Assert.True(File.Exists(planted)); // neither counted nor deleted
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
    public async Task A_backup_made_while_the_clock_ran_ahead_does_not_make_retention_delete_each_new_backup()
    {
        // Retention keeps the backups recorded last, not those with the latest time: a backup dated a year ahead is
        // pruned in its turn instead of making every new backup look like the oldest one.
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            SqliteMaterialBackup backup = Assert.Single(runtime.Backups) with { Retention = 2 };
            DateTimeOffset now = DateTimeOffset.Parse("2026-11-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
            string ahead = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddYears(1), Ct);
            string second = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddHours(1), Ct);
            Assert.True(File.Exists(ahead));
            Assert.True(File.Exists(second));

            string third = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddHours(2), Ct);
            Assert.False(File.Exists(ahead)); // the first one made, whatever its date
            Assert.True(File.Exists(second));
            Assert.True(File.Exists(third));

            string fourth = await SqliteMaterialBackupService.BackupOnceAsync(backup, now.AddHours(3), Ct);
            Assert.False(File.Exists(second));
            Assert.True(File.Exists(third));
            Assert.True(File.Exists(fourth));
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
    public async Task Planted_backup_names_dated_before_now_do_not_make_retention_delete_the_real_backups()
    {
        // Names dated between the last real backup and now sorted as the newest backups, so they pushed real ones out.
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct, checkHealth: false);
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        try
        {
            SqliteMaterialBackup backup = Assert.Single(runtime.Backups) with { Retention = 2 };
            DateTimeOffset t1 = DateTimeOffset.Parse("2026-11-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
            string first = await SqliteMaterialBackupService.BackupOnceAsync(backup, t1, Ct);
            string second = await SqliteMaterialBackupService.BackupOnceAsync(backup, t1.AddHours(1), Ct);

            // A copy of a real backup under a later name, and an empty file: both dated before the next backup.
            string copied = Path.Combine(backup.Directory, $"material-{backup.Backend}-20261130T110010Z.db");
            string planted = Path.Combine(backup.Directory, $"material-{backup.Backend}-20261130T110020Z.db");
            File.Copy(second, copied);
            await File.WriteAllTextAsync(planted, "x", Ct);

            string third = await SqliteMaterialBackupService.BackupOnceAsync(backup, t1.AddHours(2), logs.CreateLogger("backup"), Ct);
            Assert.False(File.Exists(first)); // retention 2 counts only the backups the gateway made
            Assert.True(File.Exists(second));
            Assert.True(File.Exists(third));
            Assert.True(File.Exists(copied)); // neither counted nor deleted
            Assert.True(File.Exists(planted));

            KeysGateway.TestUtilities.CollectingLoggerFactory.LogEntry ignored = Assert.Single(logs.Entries, e => e.EventId == 6050);
            Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Debug, ignored.Level);
            Assert.Contains("2 files", ignored.Message, StringComparison.Ordinal);
            Assert.Contains(backup.Backend, ignored.Message, StringComparison.Ordinal);
            Assert.Contains(logs.Entries, e => e.EventId == 5114 && e.Message.Contains(Path.GetFileName(first), StringComparison.Ordinal));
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
            string material = Path.Combine(dir, "material.db");
            foreach (string file in (string[])[material, backup, report])
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            }

            // The write-ahead log and shared-memory files hold recent pages; they get the database's mode.
            foreach (string file in (string[])[material + "-wal", material + "-shm"])
            {
                if (File.Exists(file))
                {
                    Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
                }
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

    // A material store whose listing always fails, as with a revoked list permission or a listing that times out.
    private sealed class UnlistableMaterialStore(KeysGateway.Storage.IMaterialStore inner) : KeysGateway.Storage.IMaterialStore
    {
        public KeysGateway.Storage.MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(KeysGateway.Storage.MaterialPartition partition, KeysGateway.MaterialRecordId id, KeysGateway.Storage.ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<KeysGateway.Storage.ProtectedRecord?> GetAsync(KeysGateway.Storage.MaterialPartition partition, KeysGateway.MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(KeysGateway.Storage.MaterialPartition partition, KeysGateway.MaterialRecordId id, KeysGateway.Storage.DeletionMode mode, CancellationToken cancellationToken)
            => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(KeysGateway.Storage.MaterialPartition partition, KeysGateway.MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(KeysGateway.Storage.MaterialPartition partition, KeysGateway.MaterialRecordId id, CancellationToken cancellationToken)
            => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<KeysGateway.Storage.MaterialRecordInfo> ListAsync(KeysGateway.Storage.MaterialPartition partition, CancellationToken cancellationToken)
            => throw new KeysGateway.Storage.StorageUnavailableException("listing failed in the test store");
    }
}
