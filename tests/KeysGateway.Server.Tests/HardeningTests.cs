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
