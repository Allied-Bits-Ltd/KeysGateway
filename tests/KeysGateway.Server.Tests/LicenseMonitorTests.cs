using System.Diagnostics;
using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Licensing;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Reload;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The licence check at start-up and the monitor that repeats it after a configuration reload or a key file change.</summary>
public sealed class LicenseMonitorTests : IDisposable
{
    private const string BrokenCheckerText = "RAW-CHECKER-EXCEPTION-TEXT";

    internal static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(50);
    internal static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(100);

    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-license-" + Guid.NewGuid().ToString("N"));
    private readonly TestLicensing licensing = new();
    private readonly CollectingLoggerFactory logs = new();
    private readonly ManualTimeProvider clock = new(new DateTimeOffset(2027, 2, 1, 0, 0, 0, TimeSpan.Zero));
    private readonly LicenseChecker checker;

    public LicenseMonitorTests()
    {
        Directory.CreateDirectory(dir);
        checker = TestChecker(licensing);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string DefaultKeyPath => Path.Combine(dir, LicenseKeyFile.DefaultFileName);

    public void Dispose()
    {
        logs.Dispose();
        licensing.Dispose();
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort clean-up of the temporary folder
        }
        catch (UnauthorizedAccessException)
        {
            // best-effort clean-up of the temporary folder
        }
    }

    [Fact]
    public void Startup_without_key_logs_7301()
    {
        LicenseCheckResult result = LicenseMonitor.CheckOnce(Configuration(), dir, checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        Assert.Equal(LicenseOutcome.Missing, result.Outcome);
        Assert.Equal(LogLevel.Information, Assert.Single(logs.Entries, e => e.EventId == 7301).Level);
        CollectingLoggerFactory.LogEntry started = Assert.Single(logs.Entries, e => e.EventId == 7310);
        Assert.Equal(LogLevel.Debug, started.Level);
        Assert.Contains("(startup)", started.Message, StringComparison.Ordinal);
        Assert.Contains(DefaultKeyPath, started.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Startup_with_valid_key_logs_7300()
    {
        string key = Mint("Valid Licensee Ltd.");
        File.WriteAllText(DefaultKeyPath, key);

        LicenseCheckResult result = LicenseMonitor.CheckOnce(Configuration(), dir, checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        CollectingLoggerFactory.LogEntry valid = Assert.Single(logs.Entries, e => e.EventId == 7300);
        Assert.Equal(LogLevel.Information, valid.Level);
        Assert.Contains("Valid Licensee Ltd.", valid.Message, StringComparison.Ordinal);
        Assert.Contains(DefaultKeyPath, valid.Message, StringComparison.Ordinal);
        AssertKeyAbsent(key);
    }

    [Fact]
    public void Startup_with_refused_key_logs_7302()
    {
        string key = licensing.Mint(Data("Other Root Ltd."), TestSigner.OtherRoot);
        File.WriteAllText(DefaultKeyPath, key);

        LicenseMonitor.CheckOnce(Configuration(), dir, checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 7302);
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Contains("not-genuine", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 7300);
        AssertKeyAbsent(key);
    }

    [Fact]
    public void Startup_with_unreadable_key_logs_7303()
    {
        // A folder where the key file should be cannot be read as a file.
        Directory.CreateDirectory(DefaultKeyPath);

        LicenseCheckResult result = LicenseMonitor.CheckOnce(Configuration(), dir, checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        Assert.Equal(LicenseOutcome.Unreadable, result.Outcome);
        CollectingLoggerFactory.LogEntry unusable = Assert.Single(logs.Entries, e => e.EventId == 7303);
        Assert.Equal(LogLevel.Warning, unusable.Level);
        Assert.Contains("unreadable", unusable.Message, StringComparison.Ordinal);
        Assert.Contains(result.FileErrorType!, unusable.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Invalid_KeyFile_value_is_reported_as_unreadable_and_never_throws()
    {
        LicenseCheckResult result = LicenseMonitor.CheckOnce(Configuration("bad\0name.key"), dir, checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        Assert.Equal(LicenseOutcome.Unreadable, result.Outcome);
        CollectingLoggerFactory.LogEntry unusable = Assert.Single(logs.Entries, e => e.EventId == 7303);
        Assert.Contains(nameof(ArgumentException), unusable.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\0', unusable.Message);
    }

    [Fact]
    public void Invalid_KeyFile_value_does_not_stop_the_configuration_binding()
    {
        // A licence setting never stops the gateway: the binding resolves the other paths and leaves this one to the monitor.
        Assert.True(ConfigurationBinding.TryBind(Configuration("bad\0name.key"), dir, out GatewayConfiguration? bound, out string? problem), problem);
        Assert.Equal("bad\0name.key", bound!.License.KeyFile);

        Assert.True(ConfigurationBinding.TryBind(Configuration("keys/my.key"), dir, out bound, out _));
        Assert.Equal(Path.Combine(dir, "keys", "my.key"), bound!.License.KeyFile);
    }

    [Fact]
    public void Absolute_KeyFile_is_used()
    {
        string elsewhere = Path.Combine(dir, "elsewhere");
        Directory.CreateDirectory(elsewhere);
        string path = Path.Combine(elsewhere, "absolute.key");
        File.WriteAllText(path, Mint("Absolute Ltd."));
        File.WriteAllText(DefaultKeyPath, Mint("Default Ltd."));

        LicenseCheckResult result = LicenseMonitor.CheckOnce(Configuration(path), Path.Combine(dir, "other-root"), checker, logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(path, result.Source);
        Assert.Contains("Absolute Ltd.", Assert.Single(logs.Entries, e => e.EventId == 7300).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Key_file_replaced_triggers_one_recheck()
    {
        await File.WriteAllTextAsync(DefaultKeyPath, Mint("First Ltd."), Ct);
        using LicenseMonitor monitor = Monitor(Configuration());
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            string next = Path.Combine(dir, "next.tmp");
            string key = Mint("Replaced Ltd.");
            await File.WriteAllTextAsync(next, key, Ct);
            File.Move(next, DefaultKeyPath, overwrite: true);

            CollectingLoggerFactory.LogEntry valid = await WaitForAsync(e => e.EventId == 7300);
            Assert.Contains("Replaced Ltd.", valid.Message, StringComparison.Ordinal);
            await Task.Delay(Debounce + (5 * PollInterval), Ct); // time for a second check, which must not come

            CollectingLoggerFactory.LogEntry started = Assert.Single(logs.Entries, e => e.EventId == 7310);
            Assert.Equal(LogLevel.Debug, started.Level);
            Assert.Contains("(key-file-changed)", started.Message, StringComparison.Ordinal);
            Assert.Single(logs.Entries, e => e.EventId == 7300);
            AssertKeyAbsent(key);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public async Task Key_file_deleted_then_recreated_quickly_yields_final_state()
    {
        await File.WriteAllTextAsync(DefaultKeyPath, Mint("First Ltd."), Ct);
        using LicenseMonitor monitor = Monitor(Configuration());
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            File.Delete(DefaultKeyPath);
            await File.WriteAllTextAsync(DefaultKeyPath, Mint("Recreated Ltd."), Ct);

            await WaitForAsync(e => e.EventId == 7300 && e.Message.Contains("Recreated Ltd.", StringComparison.Ordinal));
            await Task.Delay(Debounce + (5 * PollInterval), Ct);

            CollectingLoggerFactory.LogEntry last = logs.Entries.Last(e => e.EventId is 7300 or 7301 or 7302 or 7303);
            Assert.Equal(7300, last.EventId);
            Assert.Contains("Recreated Ltd.", last.Message, StringComparison.Ordinal);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public async Task Locked_key_file_does_not_stop_monitor()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Mandatory file locks exist on Windows only.");
        await File.WriteAllTextAsync(DefaultKeyPath, Mint("First Ltd."), Ct);
        using LicenseMonitor monitor = Monitor(Configuration());
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            using (FileStream locked = new(DefaultKeyPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                // Truncated and held: the file changed, and it cannot be read.
                CollectingLoggerFactory.LogEntry unusable = await WaitForAsync(e => e.EventId == 7303);
                Assert.Contains(nameof(IOException), unusable.Message, StringComparison.Ordinal);
            }

            await File.WriteAllTextAsync(DefaultKeyPath, Mint("After Lock Ltd."), Ct);
            await WaitForAsync(e => e.EventId == 7300 && e.Message.Contains("After Lock Ltd.", StringComparison.Ordinal));
            Assert.False(monitor.ExecuteTask!.IsCompleted);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public async Task Configuration_reload_triggers_recheck()
    {
        await File.WriteAllTextAsync(DefaultKeyPath, Mint("Reload Ltd."), Ct);
        IConfigurationRoot configuration = Configuration();
        using LicenseMonitor monitor = Monitor(configuration);
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            configuration.Reload();

            CollectingLoggerFactory.LogEntry started = await WaitForAsync(e => e.EventId == 7310);
            Assert.Contains("(configuration-reload)", started.Message, StringComparison.Ordinal);
            await WaitForAsync(e => e.EventId == 7300);
            await Task.Delay(Debounce + (5 * PollInterval), Ct);
            Assert.Single(logs.Entries, e => e.EventId == 7310);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public async Task Changed_KeyFile_setting_is_followed()
    {
        IConfigurationRoot configuration = Configuration();
        string other = Path.Combine(dir, "keys", "other.key");
        Directory.CreateDirectory(Path.GetDirectoryName(other)!);
        await File.WriteAllTextAsync(other, Mint("Other File Ltd."), Ct);
        using LicenseMonitor monitor = Monitor(configuration);
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            configuration[LicenseKeyFile.KeyFileSetting] = Path.Combine("keys", "other.key");
            configuration.Reload();

            CollectingLoggerFactory.LogEntry valid = await WaitForAsync(e => e.EventId == 7300);
            Assert.Contains("Other File Ltd.", valid.Message, StringComparison.Ordinal);
            Assert.Contains(other, valid.Message, StringComparison.Ordinal);

            // The file now watched is the configured one, not the default.
            await File.WriteAllTextAsync(DefaultKeyPath, Mint("Default Ltd."), Ct);
            await Task.Delay(Debounce + (5 * PollInterval), Ct);
            Assert.Single(logs.Entries, e => e.EventId == 7310);

            await File.WriteAllTextAsync(other, Mint("Other File Renewed Ltd."), Ct);
            await WaitForAsync(e => e.EventId == 7300 && e.Message.Contains("Other File Renewed Ltd.", StringComparison.Ordinal));
            Assert.Contains("(key-file-changed)", logs.Entries.Last(e => e.EventId == 7310).Message, StringComparison.Ordinal);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public async Task An_exception_in_a_check_is_logged_by_type_and_the_monitor_goes_on()
    {
        ThrowingSource source = new();
        IConfigurationRoot configuration = new ConfigurationBuilder().Add(source).Build();
        using LicenseMonitor monitor = Monitor(configuration);
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            source.Provider.Throw = true;
            source.Provider.Fire();
            CollectingLoggerFactory.LogEntry failed = await WaitForAsync(e => e.EventId == 6071);
            Assert.Equal(LogLevel.Warning, failed.Level);
            Assert.Contains(nameof(InvalidOperationException), failed.Message, StringComparison.Ordinal);
            Assert.Null(failed.Exception);

            // Once per outage: further failing checks are not reported again.
            source.Provider.Fire();
            await Task.Delay(Debounce + (5 * PollInterval), Ct);
            source.Provider.Fire();
            await Task.Delay(Debounce + (5 * PollInterval), Ct);
            Assert.Single(logs.Entries, e => e.EventId == 6071);

            source.Provider.Throw = false;
            source.Provider.Fire();
            await WaitForAsync(e => e.EventId == 7301);
            Assert.False(monitor.ExecuteTask!.IsCompleted);

            // A check succeeded: the next outage is reported again.
            source.Provider.Throw = true;
            source.Provider.Fire();
            await WaitForAsync(e => e.EventId == 6071 && logs.Entries.Count(x => x.EventId == 6071) == 2);
            Assert.All(logs.Entries, e => Assert.DoesNotContain(ThrowingProvider.SecretText, e.Text, StringComparison.Ordinal));
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public void A_configuration_that_cannot_be_read_does_not_fail_the_monitor_constructor()
    {
        ThrowingSource source = new();
        IConfigurationRoot configuration = new ConfigurationBuilder().Add(source).Build();
        source.Provider.Throw = true;

        using LicenseMonitor monitor = Monitor(configuration);

        Assert.Throws<InvalidOperationException>(() => monitor.CheckNow(LicenseLog.ConfigurationReloadTrigger));
    }

    [Fact]
    public async Task A_checker_that_cannot_be_created_fails_checks_once_per_outage_and_not_the_monitor()
    {
        IConfigurationRoot configuration = Configuration();
        using LicenseMonitor monitor = new(configuration, dir, BrokenChecker, clock, PollInterval, logs.CreateLogger<LicenseMonitor>()) { Debounce = Debounce };
        await monitor.StartAsync(Ct);
        try
        {
            await WaitForAsync(e => e.EventId == 6070);
            configuration.Reload();
            CollectingLoggerFactory.LogEntry failed = await WaitForAsync(e => e.EventId == 6071);
            Assert.Equal(LogLevel.Warning, failed.Level);
            Assert.Contains(nameof(TypeInitializationException), failed.Message, StringComparison.Ordinal);

            configuration.Reload();
            await File.WriteAllTextAsync(DefaultKeyPath, Mint("Broken Checker Ltd."), Ct);
            await Task.Delay(Debounce + (5 * PollInterval), Ct);
            configuration.Reload();
            await Task.Delay(Debounce + (5 * PollInterval), Ct);

            Assert.Single(logs.Entries, e => e.EventId == 6071);
            Assert.False(monitor.ExecuteTask!.IsCompleted);
        }
        finally
        {
            await monitor.StopAsync(Ct);
        }
    }

    [Fact]
    public void A_startup_check_that_throws_is_logged_by_type_and_returns_no_result()
    {
        LicenseCheckResult? result = LicenseMonitor.CheckAtStartup(Configuration(), dir, BrokenChecker, logs.CreateLogger<LicenseMonitor>());

        Assert.Null(result);
        CollectingLoggerFactory.LogEntry failed = Assert.Single(logs.Entries);
        Assert.Equal(6072, failed.EventId);
        Assert.Equal(LogLevel.Warning, failed.Level);
        Assert.Contains(nameof(TypeInitializationException), failed.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(BrokenCheckerText, failed.Text, StringComparison.Ordinal);
        Assert.Null(failed.Exception);
    }

    [Fact]
    public void A_startup_check_reports_the_license()
    {
        File.WriteAllText(DefaultKeyPath, Mint("Startup Ltd."));

        LicenseCheckResult? result = LicenseMonitor.CheckAtStartup(Configuration(), dir, () => checker, logs.CreateLogger<LicenseMonitor>());

        Assert.Equal(LicenseOutcome.Valid, result?.Outcome);
        Assert.Contains("(startup)", Assert.Single(logs.Entries, e => e.EventId == 7310).Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6072);
    }

    [Fact]
    public void CheckNow_logs_with_the_given_trigger()
    {
        File.WriteAllText(DefaultKeyPath, Mint("Now Ltd."));
        using LicenseMonitor monitor = Monitor(Configuration());

        LicenseCheckResult result = monitor.CheckNow(LicenseLog.ConfigurationReloadTrigger);

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Contains("(configuration-reload)", Assert.Single(logs.Entries, e => e.EventId == 7310).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void License_change_does_not_log_restart_needed()
    {
        string file = Path.Combine(dir, "appsettings.json");
        File.WriteAllText(file, """
            {
              "KeysGateway": {
                "Mode": "Development",
                "MetadataStores": { "meta": { "Type": "InMemory" } },
                "Backends": { "local": { "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "KG_TEST_LICENSE_DEV_KEY" } } },
                "Namespaces": { "pg-a": { "Backend": "local", "MetadataStore": "meta" } },
                "Kmip": { "Enabled": false },
                "Vault": { "Enabled": false }
              }
            }
            """);
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddJsonFile(file, optional: false, reloadOnChange: false)
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();
        Assert.True(ConfigurationBinding.TryBind(configuration, dir, out GatewayConfiguration? startup, out string? problem), problem);
        using ConfigurationReloader reloader = new(
            configuration, startup!, dir, _ => null, [NamespaceId.Parse("pg-a")], null, null, null, TimeSpan.FromMinutes(1), logs.CreateLogger<ConfigurationReloader>());

        configuration[LicenseKeyFile.KeyFileSetting] = Path.Combine("keys", "other.key");
        Assert.True(reloader.ReloadNow());
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6003);

        // A setting that needs a restart is still reported.
        configuration["KeysGateway:ReconcileInterval"] = "00:10:00";
        reloader.ReloadNow();
        Assert.Contains(logs.Entries, e => e.EventId == 6003);
    }

    internal static LicenseChecker TestChecker(TestLicensing licensing) => new(licensing.Policy, 1, new DateOnly(2026, 6, 1));

    internal static AlliedBits.LicenseKeyLib.LicenseData Data(string licensee) =>
        TestLicensing.Data(licensee: licensee, issueDate: new DateOnly(2026, 1, 1));

    internal static IConfigurationRoot Configuration(string? keyFile = null) => new ConfigurationBuilder()
        .AddInMemoryCollection(keyFile is null ? new Dictionary<string, string?>() : new Dictionary<string, string?> { [LicenseKeyFile.KeyFileSetting] = keyFile })
        .Build();

    // What LicenseChecker.Default throws when the compiled-in release date is not a date.
    private static LicenseChecker BrokenChecker() =>
        throw new TypeInitializationException("KeysGateway.Licensing.BuildInfo", new InvalidOperationException(BrokenCheckerText));

    private string Mint(string licensee) => licensing.Mint(Data(licensee));

    private LicenseMonitor Monitor(IConfiguration configuration) =>
        new(configuration, dir, checker, clock, PollInterval, logs.CreateLogger<LicenseMonitor>()) { Debounce = Debounce };

    private async Task<CollectingLoggerFactory.LogEntry> WaitForAsync(Func<CollectingLoggerFactory.LogEntry, bool> match)
    {
        long start = Stopwatch.GetTimestamp();
        while (true)
        {
            if (logs.Entries.FirstOrDefault(match) is { } found)
            {
                return found;
            }

            if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(15))
            {
                Assert.Fail("The expected event was not logged:" + Environment.NewLine + string.Join(Environment.NewLine, logs.Entries.Select(e => $"{e.EventId} {e.Level}: {e.Message}")));
            }

            await Task.Delay(20, Ct);
        }
    }

    private void AssertKeyAbsent(string key)
    {
        string compact = key.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        string base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(compact));
        string hex = Convert.ToHexString(Encoding.UTF8.GetBytes(compact));
        foreach (CollectingLoggerFactory.LogEntry entry in logs.Entries)
        {
            Assert.DoesNotContain(compact[..Math.Min(24, compact.Length)], entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(compact[^Math.Min(24, compact.Length)..], entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(base64[..24], entry.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(hex[..24], entry.Text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private sealed class ThrowingSource : IConfigurationSource
    {
        public ThrowingProvider Provider { get; } = new();

        public IConfigurationProvider Build(IConfigurationBuilder builder) => Provider;
    }

    private sealed class ThrowingProvider : ConfigurationProvider
    {
        public const string SecretText = "RAW-PROVIDER-EXCEPTION-TEXT";

        private volatile bool fail;

        public bool Throw
        {
            get => fail;
            set => fail = value;
        }

        public override bool TryGet(string key, out string? value) => Throw ? throw new InvalidOperationException(SecretText) : base.TryGet(key, out value);

        public void Fire() => OnReload();
    }
}
