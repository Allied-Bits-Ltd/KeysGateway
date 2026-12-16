using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Health;
using KeysGateway.Server.Reload;
using KeysGateway.TestUtilities;
using KeysGateway.Vault;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Server.Tests;

/// <summary>Configuration reload, readiness and the validation of the rate-limit, cache, health and listener-limit settings.</summary>
public sealed class HardeningTests : IDisposable
{
    private const string DevKeyVariable = "KG_TEST_HARDENING_DEV_KEY";
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-hardening-" + Guid.NewGuid().ToString("N"));
    private readonly TestPki pki = TestPki.Create();
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal)
    {
        ["KEYSGATEWAY_TOKEN_PEPPER"] = Convert.ToBase64String(new byte[32]),
        [DevKeyVariable] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i * 3)).ToArray()),
    };

    public HardeningTests()
    {
        Directory.CreateDirectory(dir);
        using X509Certificate2 server = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        pki.ExportPem(dir, new Dictionary<string, X509Certificate2> { ["server"] = server });
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Tokens_reload_from_an_edited_file_and_an_invalid_edit_keeps_the_running_ones()
    {
        byte[] pepper = new byte[32];
        string tokenA = VaultTokens.Create();
        string tokenB = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "a", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, tokenA) });
        string file = WriteConfig(config);
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonFile(file, optional: false, reloadOnChange: false).Build();

        VaultApiOptions vault = new() { TokenPepper = pepper };
        vault.Tokens.Add(new VaultTokenEntry { Name = "a", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, tokenA) });
        VaultTokenAuthenticator authenticator = new(vault);
        using ConfigurationReloader reloader = new(
            configuration, config, AppContext.BaseDirectory, env.GetValueOrDefault, [NamespaceId.Parse("pg-a")], null, authenticator, null, TimeSpan.FromMinutes(1), NullLogger<ConfigurationReloader>.Instance);

        // Rotate: add B, remove A.
        config.Vault.Tokens.Clear();
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "b", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, tokenB) });
        WriteConfig(config, file);
        configuration.Reload();
        Assert.True(reloader.ReloadNow());
        Assert.Null(authenticator.Authenticate(tokenA));
        Assert.Equal("b", authenticator.Authenticate(tokenB)?.Principal.Id);

        // An invalid edit is refused as a whole.
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "broken", Namespace = "pg-a", TokenHash = "not-a-hash" });
        WriteConfig(config, file);
        configuration.Reload();
        Assert.False(reloader.ReloadNow());
        Assert.Equal("b", authenticator.Authenticate(tokenB)?.Principal.Id);
    }

    [Fact]
    public void Disabling_vault_in_a_reload_revokes_every_token_at_once()
    {
        // Removing a token and setting Vault:Enabled to false in one edit must not leave the
        // running endpoint with the old tokens until the restart.
        using CollectingLoggerFactory logs = new();
        byte[] pepper = new byte[32];
        string token = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "t", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, token) });
        string file = WriteConfig(config);
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonFile(file, optional: false, reloadOnChange: false).Build();
        VaultApiOptions vault = new() { TokenPepper = pepper };
        vault.Tokens.Add(new VaultTokenEntry { Name = "t", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, token) });
        VaultTokenAuthenticator authenticator = new(vault);
        using ConfigurationReloader reloader = new(
            configuration, config, AppContext.BaseDirectory, env.GetValueOrDefault, [NamespaceId.Parse("pg-a")], null, authenticator, null, TimeSpan.FromMinutes(1), logs.CreateLogger<ConfigurationReloader>());
        Assert.Equal("t", authenticator.Authenticate(token)?.Principal.Id);

        config.Vault.Enabled = false;
        WriteConfig(config, file);
        configuration.Reload();
        Assert.True(reloader.ReloadNow());
        Assert.Null(authenticator.Authenticate(token));
        CollectingLoggerFactory.LogEntry disabled = Assert.Single(logs.Entries, e => e.EventId == 6032);
        Assert.Equal(LogLevel.Warning, disabled.Level);
        Assert.Contains("Vault", disabled.Message, StringComparison.Ordinal);
        Assert.All(logs.Entries, e => Assert.DoesNotContain(token, e.Text, StringComparison.Ordinal));
    }

    [Fact]
    public void A_revocation_applies_although_the_same_edit_adds_a_namespace_with_a_mount_and_a_token()
    {
        // The token for the new namespace (which runs only after a restart) made the whole
        // reload fail, so the token removed in the same edit kept working until a restart.
        using CollectingLoggerFactory logs = new();
        byte[] pepper = new byte[32];
        string compromised = VaultTokens.Create();
        string kept = VaultTokens.Create();
        string later = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "compromised", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, compromised) });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "kept", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, kept) });
        string file = WriteConfig(config);
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonFile(file, optional: false, reloadOnChange: false).Build();
        VaultApiOptions vault = new() { TokenPepper = pepper };
        vault.Tokens.Add(new VaultTokenEntry { Name = "compromised", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, compromised) });
        vault.Tokens.Add(new VaultTokenEntry { Name = "kept", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, kept) });
        VaultTokenAuthenticator authenticator = new(vault);
        using ConfigurationReloader reloader = new(
            configuration, config, AppContext.BaseDirectory, env.GetValueOrDefault, [NamespaceId.Parse("pg-a")], null, authenticator, null, TimeSpan.FromMinutes(1), logs.CreateLogger<ConfigurationReloader>());

        // One edit: revoke a token, add a namespace with a mount and a token for it, and a mistyped restart-only mount.
        config.Vault.Tokens.RemoveAll(t => t.Name == "compromised");
        config.Namespaces["pg-b"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde-b", Namespace = "pg-b" });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "sys/oops", Namespace = "pg-a" });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "later", Namespace = "pg-b", TokenHash = VaultTokens.Hash(pepper, later), Mounts = { "tde-b" } });
        WriteConfig(config, file);
        configuration.Reload();
        Assert.True(reloader.ReloadNow());

        Assert.Null(authenticator.Authenticate(compromised));
        Assert.Equal("kept", authenticator.Authenticate(kept)?.Principal.Id);
        Assert.Null(authenticator.Authenticate(later)); // its namespace is not running before the restart
        CollectingLoggerFactory.LogEntry deferred = Assert.Single(logs.Entries, e => e.EventId == 6030);
        Assert.Equal(LogLevel.Warning, deferred.Level);
        Assert.Contains("Vault:Tokens:later", deferred.Message, StringComparison.Ordinal);
        Assert.Contains("pg-b", deferred.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry restart = Assert.Single(logs.Entries, e => e.EventId == 6031);
        Assert.Equal(LogLevel.Warning, restart.Level);
        Assert.Contains("sys/oops", restart.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6002);
        foreach (CollectingLoggerFactory.LogEntry entry in logs.Entries)
        {
            foreach (string token in (string[])[compromised, kept, later])
            {
                Assert.DoesNotContain(token, entry.Text, StringComparison.Ordinal);
                Assert.DoesNotContain(VaultTokens.Hash(pepper, token), entry.Text, StringComparison.OrdinalIgnoreCase);
            }
        }

        // A token for a namespace that is not configured at all is still a mistake that refuses the edit.
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "typo", Namespace = "pg-c", TokenHash = VaultTokens.Hash(pepper, VaultTokens.Create()) });
        WriteConfig(config, file);
        configuration.Reload();
        Assert.False(reloader.ReloadNow());
        Assert.Contains(logs.Entries, e => e.EventId == 6002 && e.Message.Contains("pg-c", StringComparison.Ordinal));
        Assert.Equal("kept", authenticator.Authenticate(kept)?.Principal.Id);
    }

    // A value that does not convert to its setting's type is an invalid edit like any
    // other. It used to throw out of the reloader, fault the hosted service and stop the gateway.
    [Theory]
    [InlineData("KeysGateway:Health:Interval", "30s")]
    [InlineData("KeysGateway:Kmip:MaxConnections", "lots")]
    public void A_mistyped_value_in_a_live_edit_is_refused_and_the_running_settings_stay(string key, string value)
    {
        using CollectingLoggerFactory logs = new();
        byte[] pepper = new byte[32];
        string tokenA = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "a", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, tokenA) });
        string file = WriteConfig(config);
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddJsonFile(file, optional: false, reloadOnChange: false)
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();
        VaultApiOptions vault = new() { TokenPepper = pepper };
        vault.Tokens.Add(new VaultTokenEntry { Name = "a", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, tokenA) });
        VaultTokenAuthenticator authenticator = new(vault);
        using ConfigurationReloader reloader = new(
            configuration, config, AppContext.BaseDirectory, env.GetValueOrDefault, [NamespaceId.Parse("pg-a")], null, authenticator, null, TimeSpan.FromMinutes(1), logs.CreateLogger<ConfigurationReloader>());

        configuration[key] = value; // an operator's typo in a live edit
        Assert.False(reloader.ReloadNow());
        Assert.Equal("a", authenticator.Authenticate(tokenA)?.Principal.Id);
        CollectingLoggerFactory.LogEntry invalid = Assert.Single(logs.Entries, e => e.EventId == 6002);
        Assert.Equal(LogLevel.Error, invalid.Level);
        if (value.Length > 0)
        {
            Assert.Contains(key, invalid.Message, StringComparison.Ordinal); // the setting is named ...
            Assert.DoesNotContain(value, invalid.Text, StringComparison.Ordinal); // ... but never its value
        }
    }

    [Fact]
    public async Task A_faulted_background_service_gives_exit_code_70()
    {
        // A default host stops with exit code 0 after a background service failed, so no service manager restarts it.
        // The gateway reports 70: not 1 or 243, which the systemd unit lists as codes not to restart on.
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddHostedService<Faulting>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        await host.RunAsync(Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct); // the host stops on its own (and disposes its services)
        Assert.Equal(70, HostExit.Code(services));
        Assert.Equal(HostExit.BackgroundServiceFailed, HostExit.Code(services));
    }

    [Fact]
    public async Task A_background_service_ended_by_a_stray_cancellation_gives_exit_code_70()
    {
        // An OperationCanceledException that is not the shutdown's (a timeout, a token of the service's own) leaves the
        // task Canceled, not Faulted. The host stops as for a failure, so the exit code must say so too.
        using CollectingLoggerFactory logs = new();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<ILoggerFactory>(logs);
        builder.Services.AddHostedService<StrayCancellation>();
        builder.Services.AddHostedService<Quiet>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        Func<int> exitCode = HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        try
        {
            await host.RunAsync(Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct); // the host stops on its own
            Assert.True(services.OfType<StrayCancellation>().Single().ExecuteTask!.IsCanceled);
            Assert.Equal(HostExit.BackgroundServiceFailed, exitCode());
            Assert.Equal(HostExit.BackgroundServiceFailed, Environment.ExitCode);
        }
        finally
        {
            Environment.ExitCode = before; // the test process's own exit code
        }

        CollectingLoggerFactory.LogEntry cancelled = Assert.Single(logs.Entries, e => e.EventId == 6062);
        Assert.Equal(LogLevel.Error, cancelled.Level);
        Assert.Contains(nameof(StrayCancellation), cancelled.Message, StringComparison.Ordinal);
        Assert.Contains("exit code 70", cancelled.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Background_services_cancelled_by_the_shutdown_give_exit_code_0()
    {
        // Quiet ends Canceled when the host stops it: that is the shutdown, not a failure.
        using CollectingLoggerFactory logs = new();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<ILoggerFactory>(logs);
        builder.Services.AddHostedService<Quiet>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        Func<int> exitCode = HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        await host.StartAsync(Ct);
        await host.StopAsync(Ct);
        Assert.True(services.Single().ExecuteTask!.IsCanceled);
        Assert.Equal(0, exitCode());
        Assert.Equal(before, Environment.ExitCode);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6062);
    }

    [Fact]
    public void The_failure_exit_code_is_not_one_that_the_systemd_unit_refuses_to_restart_on()
    {
        string unit = File.ReadAllText(Path.Combine(RepositoryRoot(), "setup", "Linux", "pack", "keysgateway.service"));
        string line = unit.Split('\n').Single(l => l.StartsWith("RestartPreventExitStatus=", StringComparison.Ordinal));
        string[] codes = line["RestartPreventExitStatus=".Length..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.DoesNotContain(HostExit.BackgroundServiceFailed.ToString(System.Globalization.CultureInfo.InvariantCulture), codes);
        Assert.DoesNotContain(HostExit.StartupFailed.ToString(System.Globalization.CultureInfo.InvariantCulture), codes);
        Assert.Contains(HostExit.InvalidConfiguration.ToString(System.Globalization.CultureInfo.InvariantCulture), codes);
        Assert.Contains("Restart=on-failure", unit, StringComparison.Ordinal);

        // A crash leaves no core dump with the process memory (key material included).
        Assert.Contains("LimitCORE=0", unit.Split('\n').Select(l => l.TrimEnd('\r')));
    }

    [Fact]
    public async Task The_exit_code_is_set_while_the_host_stops()
    {
        // The code returned from Main comes too late for a Windows service (see the next test), so it is also set while
        // the host stops.
        int code = await RunFaultingHost(lifetime: null);
        Assert.Equal(70, code);
    }

    [Fact]
    public async Task A_windows_service_reports_the_exit_code_when_it_stops()
    {
        // A Windows service reports SERVICE_STOPPED, with its exit code, before Main returns. The host lifetime here
        // stands in for WindowsServiceLifetime, which is a ServiceBase.
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows services only.");
            return;
        }

        using RecordingLifetime recording = new();
        await RunFaultingHost(recording);
        Assert.Equal(70, recording.CodeAtStop);
    }

    private static async Task<int> RunFaultingHost(IHostLifetime? lifetime)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddHostedService<Faulting>();
        if (lifetime is not null)
        {
            builder.Services.AddSingleton(lifetime);
        }

        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        try
        {
            await host.RunAsync(Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct);
            return Environment.ExitCode;
        }
        finally
        {
            Environment.ExitCode = before; // the test process's own exit code
        }
    }

    [Fact]
    public async Task A_host_that_stops_normally_leaves_the_exit_code_alone()
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddHostedService<Quiet>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        await host.StartAsync(Ct);
        await host.StopAsync(Ct);
        Assert.Equal(before, Environment.ExitCode);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private sealed class RecordingLifetime : System.ServiceProcess.ServiceBase, IHostLifetime
    {
        public int CodeAtStop { get; private set; } = -1;

        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken)
        {
            CodeAtStop = ExitCode; // what ServiceBase would report with SERVICE_STOPPED
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task A_host_without_failures_gives_exit_code_0()
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddHostedService<Quiet>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        await host.StartAsync(Ct);
        await host.StopAsync(Ct);
        Assert.Equal(0, HostExit.Code(services));
    }

    [Theory]
    [InlineData("Kestrel:Endpoints:Plain:Url", "http://0.0.0.0:8201", "Kestrel:Endpoints")]
    [InlineData("Kestrel:Certificates:Default:Path", "x.pfx", "Kestrel:Certificates")]
    [InlineData("preferHostingUrls", "true", "preferHostingUrls")]
    [InlineData("FORWARDEDHEADERS_ENABLED", "true", "ASPNETCORE_FORWARDEDHEADERS_ENABLED")]
    public void Kestrel_endpoint_and_forwarded_header_settings_are_refused(string key, string value, string named)
    {
        // These would add plain-HTTP listeners for the Vault API, replace the gateway's own, or trust
        // X-Forwarded-For for the audit trail.
        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [key] = value }).Build();
        string error = Assert.Single(HostSettings.Validate(configuration));
        Assert.StartsWith(named, error, StringComparison.Ordinal);
    }

    [Fact]
    public void Ordinary_host_settings_are_accepted()
    {
        // The container base image sets ASPNETCORE_HTTP_PORTS; the gateway's code endpoints override it.
        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["http_ports"] = "8080",
            ["urls"] = "http://+:5000",
            ["preferHostingUrls"] = "false",
            ["Kestrel:Limits:MaxRequestBodySize"] = "1000",
        }).Build();
        Assert.Empty(HostSettings.Validate(configuration));
    }

    [Fact]
    public async Task Port_0_and_an_out_of_range_connection_limit_are_refused()
    {
        // With port 0 the health listener could not be told apart from the Vault listener.
        GatewayConfiguration config = Config();
        config.Vault.Enabled = true;
        config.Vault.Url = "http://127.0.0.1:0"; // a dynamic Vault port is fine (tests use it)
        config.Health.Url = "http://127.0.0.1:0";
        config.Vault.MaxConnections = 0;
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("Health: Url must name a port other than 0", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:MaxConnections must be from 1 to 100000", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0, 32, "Vault:MaxConnectionsPerAddress must be from 1 to 100000")]
    [InlineData(100001, 32, "Vault:MaxConnectionsPerAddress must be from 1 to 100000")]
    [InlineData(64, 0, "Vault:MaxConcurrentRequestsPerToken must be from 1 to 10000")]
    [InlineData(64, 10001, "Vault:MaxConcurrentRequestsPerToken must be from 1 to 10000")]
    public async Task Out_of_range_per_address_and_per_token_limits_are_refused(int perAddress, int perToken, string error)
    {
        GatewayConfiguration config = Config();
        config.Vault.Enabled = true;
        config.Vault.Url = "http://127.0.0.1:0";
        config.Vault.MaxConnectionsPerAddress = perAddress;
        config.Vault.MaxConcurrentRequestsPerToken = perToken;
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith(error, StringComparison.Ordinal));
    }

    private static string RepositoryRoot()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "KeysGateway.slnx")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("KeysGateway.slnx not found above " + AppContext.BaseDirectory);
    }

    private sealed class Faulting : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            await Task.Delay(100, stoppingToken);
            throw new InvalidOperationException("fault");
        }
    }

    private sealed class StrayCancellation : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            using CancellationTokenSource own = new(TimeSpan.FromMilliseconds(100)); // a timeout of the service's own
            await Task.Delay(Timeout.Infinite, own.Token);
        }
    }

    private sealed class Quiet : BackgroundService
    {
        protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.Delay(Timeout.Infinite, stoppingToken);
    }

    /// <summary>Fails before its first await, as the KMIP listener does when its port is taken.</summary>
    private sealed class FailingAtOnce : BackgroundService
    {
        protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.FromException(new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.AddressAlreadyInUse));
    }

    /// <summary>Stands in for a stop signal (Ctrl+C, SIGTERM, a service stop) that arrives while the host starts.</summary>
    private sealed class StopSignalWhileStarting(IHostApplicationLifetime lifetime) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            lifetime.StopApplication();
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>A hosted service that takes a moment to start and honours the start token, as Kestrel does.</summary>
    private sealed class SlowStart : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_stop_during_start_up_ends_with_the_classified_exit_code(bool failingService)
    {
        // The start was cancelled when a background service failed before the host had started (the KMIP port taken)
        // or a stop signal arrived: the OperationCanceledException escaped Main as an unhandled exception.
        using CollectingLoggerFactory logs = new();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<ILoggerFactory>(logs);
        if (failingService)
        {
            builder.Services.AddHostedService<FailingAtOnce>();
        }
        else
        {
            builder.Services.AddHostedService<StopSignalWhileStarting>();
        }

        builder.Services.AddHostedService<Quiet>();
        builder.Services.AddHostedService<SlowStart>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        Func<int> exitCode = HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        using StringWriter error = new();
        int? code;
        try
        {
            code = await HostExit.StartAsync(host, exitCode, error).WaitAsync(TimeSpan.FromSeconds(20), Ct);
            Assert.Equal(failingService ? HostExit.BackgroundServiceFailed : before, Environment.ExitCode);
        }
        finally
        {
            Environment.ExitCode = before; // the test process's own exit code
        }

        int expected = failingService ? HostExit.BackgroundServiceFailed : 0;
        Assert.Equal(expected, code);
        Assert.Empty(error.ToString()); // not a failed start
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6060);
        CollectingLoggerFactory.LogEntry stopped = Assert.Single(logs.Entries, e => e.EventId == 6063);
        Assert.Equal(LogLevel.Information, stopped.Level);
        Assert.Contains(failingService ? "(background-service-failed)" : "(stop-requested)", stopped.Message, StringComparison.Ordinal);
        Assert.Contains("exit code " + expected.ToString(System.Globalization.CultureInfo.InvariantCulture), stopped.Message, StringComparison.Ordinal);
        Assert.True(services.OfType<Quiet>().Single().ExecuteTask!.IsCompleted); // the services that started were stopped
    }

    [Fact]
    public async Task A_stop_signal_after_a_background_service_started_ends_with_exit_code_0_and_no_failure_event()
    {
        // A background service links its stopping token to the start token, so a stop during start-up cancels the
        // services that had already started. Their cancelled tasks were taken for stray cancellations: event 6062 and
        // exit code 70 for a plain stop.
        using CollectingLoggerFactory logs = new();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<ILoggerFactory>(logs);
        builder.Services.AddHostedService<Quiet>();
        builder.Services.AddHostedService<StopSignalWhileStarting>();
        builder.Services.AddHostedService<SlowStart>();
        using IHost host = builder.Build();
        IReadOnlyList<BackgroundService> services = HostExit.BackgroundServices(host.Services);
        Func<int> exitCode = HostExit.ReportWhileStopping(host, services);
        int before = Environment.ExitCode;
        using StringWriter error = new();
        int? code;
        try
        {
            code = await HostExit.StartAsync(host, exitCode, error).WaitAsync(TimeSpan.FromSeconds(20), Ct);
            Assert.Equal(before, Environment.ExitCode);
        }
        finally
        {
            Environment.ExitCode = before; // the test process's own exit code
        }

        Assert.True(services.OfType<Quiet>().Single().ExecuteTask!.IsCanceled);
        Assert.Equal(0, code);
        Assert.Equal(0, exitCode());
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 6062);
        Assert.Contains("(stop-requested)", Assert.Single(logs.Entries, e => e.EventId == 6063).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_restart_settings_change_the_restart_fingerprint()
    {
        GatewayConfiguration a = Config();
        string baseline = GatewayComposer.RestartFingerprint(a);

        a.Vault.Tokens.Add(new TokenConfiguration { Name = "t", Namespace = "pg-a", TokenHash = new string('b', 64) });
        a.Kmip.ClientRules.Add(new ClientRuleConfiguration { Name = "extra", Namespace = "pg-a", SubjectCommonName = "x" });
        a.Kmip.TrustedClientCaPaths.Add("other-ca.pem");
        a.Kmip.RevocationMode = "Offline";
        a.Kmip.CredentialPepperEnvironmentVariable = "OTHER_PEPPER";
        Assert.Equal(baseline, GatewayComposer.RestartFingerprint(a));

        a.Namespaces["pg-b"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        Assert.NotEqual(baseline, GatewayComposer.RestartFingerprint(a));
    }

    [Fact]
    public async Task A_health_check_that_throws_is_an_unhealthy_check_and_a_failed_run_does_not_stop_the_loop()
    {
        // Only cancellation was caught, so an unexpected exception from a backend failed
        // the whole readiness run, and the readiness service (and with it the host) stopped.
        using CollectingLoggerFactory logs = new();
        using KeysGateway.Core.Protection.DevelopmentKeyProtector protector = new();
        ThrowingStore throwing = new();
        NamespaceRegistry registry = new([new GatewayNamespace(NamespaceId.Parse("pg-a"), new KeysGateway.Core.Storage.InMemory.InMemoryMetadataStore(), throwing, protector, new NamespaceOptions())]);
        using ReadinessMonitor monitor = new(registry, TimeSpan.FromSeconds(30), TimeProvider.System, logs.CreateLogger<ReadinessMonitor>());

        ReadinessReport report = await monitor.CheckNowAsync(Ct);
        Assert.Equal("Unhealthy", report.Status);
        Assert.Contains(logs.Entries, e => e.EventId == 5202 && e.Message.Contains("InvalidOperationException", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains(ThrowingStore.SecretText, StringComparison.Ordinal));

        // A run that fails as a whole is logged, and the loop goes on.
        throwing.FailEverything = true;
        await monitor.StartAsync(Ct);
        for (int i = 0; i < 100 && !logs.Entries.Any(e => e.EventId == 5203); i++)
        {
            await Task.Delay(50, Ct);
        }

        await monitor.StopAsync(Ct);
        Assert.Contains(logs.Entries, e => e is { EventId: 5203, Level: LogLevel.Error });
        Assert.False(monitor.ExecuteTask?.IsFaulted ?? false);
    }

    private sealed class ThrowingStore : KeysGateway.Storage.IMaterialStore, KeysGateway.Health.IBackendHealthCheck
    {
        public const string SecretText = "RAW-BACKEND-EXCEPTION-TEXT";

        private readonly KeysGateway.Core.Storage.InMemory.InMemoryMaterialStore inner = new();

        public bool FailEverything { get; set; }

        public KeysGateway.Storage.MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task<KeysGateway.Health.BackendHealth> CheckHealthAsync(CancellationToken cancellationToken) => throw new InvalidOperationException(SecretText);

        // Distinct() hashes the stores: with FailEverything this throws outside every per-check handler.
#pragma warning disable S3877 // Deliberate: the test needs an exception outside every per-check handler.
        public override int GetHashCode() => FailEverything ? throw new InvalidOperationException(SecretText) : base.GetHashCode();
#pragma warning restore S3877

        public override bool Equals(object? obj) => ReferenceEquals(this, obj);

        public Task PutAsync(KeysGateway.Storage.MaterialPartition partition, MaterialRecordId id, KeysGateway.Storage.ProtectedRecord record, CancellationToken cancellationToken) => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<KeysGateway.Storage.ProtectedRecord?> GetAsync(KeysGateway.Storage.MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(KeysGateway.Storage.MaterialPartition partition, MaterialRecordId id, KeysGateway.Storage.DeletionMode mode, CancellationToken cancellationToken) => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(KeysGateway.Storage.MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(KeysGateway.Storage.MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<KeysGateway.Storage.MaterialRecordInfo> ListAsync(KeysGateway.Storage.MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }

    [Fact]
    public async Task Readiness_is_healthy_and_turns_unhealthy_when_the_kek_cannot_unwrap()
    {
        GatewayConfiguration config = Config();
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            using CollectingLoggerFactory logs = new();
            using ReadinessMonitor monitor = new(runtime.Registry, TimeSpan.FromSeconds(30), TimeProvider.System, new Microsoft.Extensions.Logging.Logger<ReadinessMonitor>(logs));
            Assert.Equal("Unknown", monitor.Report.Status); // before the first run: not ready

            ReadinessReport empty = await monitor.CheckNowAsync(Ct);
            Assert.Equal("Healthy", empty.Status);
            Assert.Contains(empty.Checks, c => c.Name == "namespace-1" && c.Status == "Healthy");

            // Store a key (creates the root key), then break the KEK.
            using (ManagedObjectService service = new(runtime.Registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance))
            {
                await service.CreateAsync(new GatewayPrincipal("t", NamespaceId.Parse("pg-a"), GatewayPermissions.DatabaseClient, "test"), new CreateKeyRequest { Algorithm = "AES", LengthBits = 256 }, Ct);
            }

            ((IDisposable)runtime.Registry.GetNamespace(NamespaceId.Parse("pg-a")).Protector).Dispose();
            ReadinessReport broken = await monitor.CheckNowAsync(Ct);
            Assert.Equal("Unhealthy", broken.Status);
            Assert.Contains(broken.Checks, c => c.Name == "namespace-1" && c.Status == "Unhealthy");
            Assert.Contains(logs.Entries, e => e.Message.Contains("namespace-1 (namespace:pg-a) failed", StringComparison.Ordinal));

            // The JSON carries statuses only.
            // The published report carries opaque names and Healthy/Unhealthy only: no namespace or backend identifiers.
            string json = JsonSerializer.Serialize(broken);
            Assert.DoesNotContain("protector", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("pg-a", json, StringComparison.Ordinal);
            Assert.DoesNotContain("in-memory", json, StringComparison.Ordinal);
            Assert.DoesNotContain("Unsafe", json, StringComparison.Ordinal);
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
    public async Task Rate_limit_cache_and_health_settings_are_validated()
    {
        GatewayConfiguration config = Config();
        config.RateLimit.PermitsPerSecond = 10;
        config.RateLimit.Burst = 5;
        config.Cache.PlaintextTtl = TimeSpan.FromMinutes(6);
        config.Health.Interval = TimeSpan.FromSeconds(1);
        config.Health.Url = "https://0.0.0.0:8081";
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("RateLimit:", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Cache:", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Health: Interval", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Health: Url", StringComparison.Ordinal));

        GatewayConfiguration good = Config();
        good.Cache.PlaintextTtl = TimeSpan.FromSeconds(30);
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(good, env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            Assert.NotNull(runtime.RateLimiter); // on by default
            Assert.Equal(TimeSpan.FromSeconds(30), runtime.PlaintextCache!.Ttl);
            Assert.Contains(runtime.Warnings, w => w.Contains("plaintext cache is on", StringComparison.Ordinal));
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
    public async Task Reconcile_interval_and_kmip_limits_are_validated()
    {
        GatewayConfiguration config = Config();
        config.ReconcileInterval = TimeSpan.Zero;
        config.Kmip.Enabled = true;
        config.Kmip.Port = 0;
        config.Kmip.MaxConnections = 0;
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("ReconcileInterval must be", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip:Port must be", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip:MaxConnections must be", StringComparison.Ordinal));

        config.ReconcileInterval = TimeSpan.FromDays(2);
        config.Kmip.Port = 70000;
        ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.StartsWith("ReconcileInterval must be", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip:Port must be", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null, "is not set")]
    [InlineData("not base64!", "must be 32 bytes")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA==", "must be 32 bytes")] // 16 bytes
    public async Task A_named_development_key_variable_must_hold_a_valid_key(string? value, string expected)
    {
        const string Variable = "KG_TEST_HARDENING_OTHER_DEV_KEY";
        GatewayConfiguration config = Config();
        config.Backends["local"].Protector.DevelopmentKeyEnvironmentVariable = Variable;
        Dictionary<string, string> environment = new(env, StringComparer.Ordinal);
        if (value is not null)
        {
            environment[Variable] = value;
        }

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, environment.GetValueOrDefault, Ct, checkHealth: false));
        string error = Assert.Single(ex.Errors, e => e.StartsWith("Backends:local:Protector: the development key", StringComparison.Ordinal));
        Assert.Contains(expected, error, StringComparison.Ordinal);
        if (value is not null)
        {
            Assert.DoesNotContain(value, error, StringComparison.Ordinal); // the key itself is never echoed
        }
    }

    [Fact]
    public void The_example_configuration_parses_and_binds()
    {
        string example = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "KeysGateway.Server", "appsettings.example.json"));
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonFile(example, optional: false, reloadOnChange: false).Build();
        GatewayConfiguration bound = new();
        configuration.GetSection(GatewayConfiguration.SectionName).Bind(bound);
        Assert.Equal(50, bound.RateLimit.PermitsPerSecond);
        Assert.True(bound.Health.Enabled);
        Assert.Equal(TimeSpan.Zero, bound.Cache.PlaintextTtl);
        Assert.NotEmpty(bound.Vault.Tokens);
        Assert.NotEmpty(bound.Kmip.ClientRules);

        // Copied as it is, the example must not turn off the Production checks or bring development components.
        Assert.Equal("Production", bound.Mode);
        Assert.True(bound.IsProduction);
        Assert.All(bound.Backends.Values, b => Assert.NotEqual("Development", b.Protector.Type));
        Assert.All(bound.Backends.Values, b => Assert.NotEqual("InMemory", b.Store.Type));
        Assert.All(bound.MetadataStores.Values, m => Assert.NotEqual("InMemory", m.Type));
        Assert.StartsWith("https://", bound.Vault.Url, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mounts_inside_other_mounts_and_token_mounts_of_another_namespace_are_refused_at_start_up()
    {
        GatewayConfiguration config = Config();
        config.Namespaces["pg-b"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Vault.Mounts.Add(new MountConfiguration { Path = "/tde/data/", Namespace = "pg-a" });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde2", Namespace = "pg-a" }); // a common prefix, not a parent
        config.Vault.Mounts.Add(new MountConfiguration { Path = "other", Namespace = "pg-b" });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "t", Namespace = "pg-a", TokenHash = new string('a', 64), Mounts = { "tde2", "other" } });

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Equal(2, ex.Errors.Count);
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Mounts:/tde/data/: the mount lies inside the mount 'tde'", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Tokens:t: Mounts names 'other', a mount of the namespace 'pg-b'; the token belongs to 'pg-a'", StringComparison.Ordinal));

        // Without them the configuration is accepted.
        config.Vault.Mounts.RemoveAll(m => m.Path == "/tde/data/");
        config.Vault.Tokens[0].Mounts.Remove("other");
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        foreach (IDisposable d in runtime.Disposables)
        {
            d.Dispose();
        }
    }

    [Fact]
    public void Mounts_inside_other_mounts_and_token_mounts_of_another_namespace_are_refused_in_a_reload()
    {
        using CollectingLoggerFactory logs = new();
        byte[] pepper = new byte[32];
        string token = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Namespaces["pg-b"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Vault.Mounts.Add(new MountConfiguration { Path = "other", Namespace = "pg-b" });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "t", Namespace = "pg-a", TokenHash = VaultTokens.Hash(pepper, token), Mounts = { "tde" } });
        string file = WriteConfig(config);
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonFile(file, optional: false, reloadOnChange: false).Build();
        VaultApiOptions vault = new() { TokenPepper = pepper };
        vault.Tokens.Add(new VaultTokenEntry { Name = "t", Namespace = NamespaceId.Parse("pg-a"), TokenHash = VaultTokens.Hash(pepper, token), Mounts = { "tde" } });
        VaultTokenAuthenticator authenticator = new(vault);
        using ConfigurationReloader reloader = new(
            configuration, config, AppContext.BaseDirectory, env.GetValueOrDefault, [NamespaceId.Parse("pg-a"), NamespaceId.Parse("pg-b")], null, authenticator, null, TimeSpan.FromMinutes(1), logs.CreateLogger<ConfigurationReloader>());

        // A token given a mount of another namespace: the edit is refused and the running token stays as it was.
        config.Vault.Tokens[0].Mounts.Add("other");
        WriteConfig(config, file);
        configuration.Reload();
        Assert.False(reloader.ReloadNow());
        CollectingLoggerFactory.LogEntry invalid = Assert.Single(logs.Entries, e => e.EventId == 6002);
        Assert.Contains("a mount of the namespace 'pg-b'", invalid.Message, StringComparison.Ordinal);
        Assert.Equal(new[] { "tde" }, authenticator.Authenticate(token)!.Value.Entry.Mounts);

        // A mount inside another needs a restart like every mount change, and is reported as a problem of the restart
        // settings, so the next start-up would refuse it.
        config.Vault.Tokens[0].Mounts.Remove("other");
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde/data", Namespace = "pg-a" });
        WriteConfig(config, file);
        configuration.Reload();
        Assert.True(reloader.ReloadNow());
        CollectingLoggerFactory.LogEntry restart = Assert.Single(logs.Entries, e => e.EventId == 6031);
        Assert.Contains("the mount lies inside the mount 'tde'", restart.Message, StringComparison.Ordinal);
        Assert.All(logs.Entries, e => Assert.DoesNotContain(token, e.Text, StringComparison.Ordinal));
    }

    public void Dispose()
    {
        pki.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(dir, recursive: true);
    }

    private static GatewayConfiguration Config()
    {
        GatewayConfiguration config = new() { Mode = "Development" };
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "InMemory" };
        config.Backends["local"] = new BackendConfiguration { Protector = new ProtectorConfiguration { Type = "Development", DevelopmentKeyEnvironmentVariable = DevKeyVariable } };
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Kmip.Enabled = false;
        config.Vault.Url = "http://127.0.0.1:0";
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde", Namespace = "pg-a" });
        return config;
    }

    private string WriteConfig(GatewayConfiguration config, string? path = null)
    {
        path ??= Path.Combine(dir, "appsettings.json");
        JsonObject root = new() { [GatewayConfiguration.SectionName] = JsonSerializer.SerializeToNode(config) };
        File.WriteAllText(path, root.ToJsonString());
        return path;
    }
}
