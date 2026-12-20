using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Transit;
using KeysGateway.Server.Configuration;
using KeysGateway.TestUtilities;
using KeysGateway.Vault;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The Transit engine in the server: the cache settings, mount paths, the effective configuration and a host that serves Transit over HTTPS.</summary>
public sealed class TransitWiringTests : IDisposable
{
    private static readonly byte[] Pepper = new byte[32];
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-transit-" + Guid.NewGuid().ToString("N"));
    private readonly TestPki pki = TestPki.Create();
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal) { ["KEYSGATEWAY_TOKEN_PEPPER"] = Convert.ToBase64String(Pepper) };

    public TransitWiringTests()
    {
        using X509Certificate2 server = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        pki.ExportPem(dir, new Dictionary<string, X509Certificate2> { ["server"] = server });
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("-00:00:01", 10_000, "TransitKeyTtl")]
    [InlineData("1.01:00:00", 10_000, "TransitKeyTtl")]
    [InlineData("00:15:00", -1, "TransitKeyCapacity")]
    [InlineData("00:15:00", 1_000_001, "TransitKeyCapacity")]
    public async Task Transit_key_cache_settings_out_of_range_are_refused(string ttl, int capacity, string option)
    {
        GatewayConfiguration config = Config();
        config.Cache.TransitKeyTtl = TimeSpan.Parse(ttl, System.Globalization.CultureInfo.InvariantCulture);
        config.Cache.TransitKeyCapacity = capacity;

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.StartsWith("Cache: " + option + " must be from 0", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("1.00:00:00", 10_000)]
    [InlineData("00:15:00", 1_000_000)]
    public async Task Transit_key_cache_settings_at_the_upper_bounds_are_accepted(string ttl, int capacity)
    {
        GatewayConfiguration config = Config();
        config.Cache.TransitKeyTtl = TimeSpan.Parse(ttl, System.Globalization.CultureInfo.InvariantCulture);
        config.Cache.TransitKeyCapacity = capacity;

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        try
        {
            Assert.NotNull(runtime.TransitKeyCache);
        }
        finally
        {
            Dispose(runtime);
        }
    }

    [Fact]
    public async Task Transit_key_cache_defaults_to_fifteen_minutes_and_ten_thousand_entries()
    {
        CacheConfiguration defaults = new();
        Assert.Equal(TimeSpan.FromMinutes(15), defaults.TransitKeyTtl);
        Assert.Equal(10_000, defaults.TransitKeyCapacity);

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(), env.GetValueOrDefault, Ct);
        try
        {
            Assert.NotNull(runtime.TransitKeyCache);
            Assert.True(runtime.TransitKeyCache.Enabled);
            Assert.Contains(runtime.Disposables, d => ReferenceEquals(d, runtime.TransitKeyCache));
        }
        finally
        {
            Dispose(runtime);
        }
    }

    [Theory]
    [InlineData("00:00:00", 10_000)]
    [InlineData("00:15:00", 0)]
    public async Task Transit_key_cache_is_off_with_a_zero_ttl_or_capacity(string ttl, int capacity)
    {
        GatewayConfiguration config = Config();
        config.Cache.TransitKeyTtl = TimeSpan.Parse(ttl, System.Globalization.CultureInfo.InvariantCulture);
        config.Cache.TransitKeyCapacity = capacity;

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        try
        {
            Assert.Null(runtime.TransitKeyCache);
        }
        finally
        {
            Dispose(runtime);
        }
    }

    [Fact]
    public async Task The_effective_configuration_shows_the_transit_key_cache_settings()
    {
        GatewayConfiguration config = Config();
        config.Cache.TransitKeyTtl = TimeSpan.FromMinutes(7);
        config.Cache.TransitKeyCapacity = 1234;
        using CollectingLoggerFactory logs = new();

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, loggers: logs);
        Dispose(runtime);

        Assert.Contains(logs.Entries, e => e.EventId == 5322
            && e.Message.Contains("Transit key cache TTL 00:07:00", StringComparison.Ordinal)
            && e.Message.Contains("capacity 1234", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Transit", "Transit")]
    [InlineData("Kv", "Kv")]
    [InlineData("Kv", "Transit")]
    public async Task Two_mounts_may_not_share_a_path_whatever_their_types(string first, string second)
    {
        GatewayConfiguration config = Config();
        config.Vault.Mounts.Clear();
        config.Vault.Mounts.Add(new MountConfiguration { Path = "shared", Namespace = "pg-a", Type = first });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "/shared/", Namespace = "pg-a", Type = second });

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains("the name 'shared' is used more than once", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Mounts_with_the_same_path_in_different_namespaces_are_refused()
    {
        GatewayConfiguration config = Config();
        config.Namespaces["pg-b"] = new NamespaceConfiguration { Backend = "dev", MetadataStore = "meta" };
        config.Vault.Mounts.Clear();
        config.Vault.Mounts.Add(new MountConfiguration { Path = "transit", Namespace = "pg-a", Type = "Transit" });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "transit", Namespace = "pg-b", Type = "Transit" });

        // Tokens name their mounts by path alone, so a path must name one mount.
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains("the name 'transit' is used more than once", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_host_with_a_transit_mount_encrypts_and_decrypts_over_https_with_a_configured_token()
    {
        string token = VaultTokens.Create();
        GatewayConfiguration config = Config();
        config.Vault.Url = "https://127.0.0.1:0";
        config.Vault.CertificatePath = Path.Combine(dir, "server.pem");
        config.Vault.CertificateKeyPath = Path.Combine(dir, "server.key");
        config.Vault.Mounts.Clear();
        config.Vault.Mounts.Add(new MountConfiguration { Path = "transit", Namespace = "pg-a", Type = "Transit" });
        TokenConfiguration entry = new() { Name = "app", Namespace = "pg-a", TokenHash = VaultTokens.Hash(Pepper, token) };
        entry.Permissions.AddRange(["Create", "Lifecycle", "Encrypt", "Decrypt", "ReadMetadata"]);
        entry.Mounts.Add("transit");
        config.Vault.Tokens.Clear();
        config.Vault.Tokens.Add(entry);

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http1;
            listen.UseHttps(runtime.VaultCertificate!);
        }));
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<INamespaceRegistry>(runtime.Registry);
        builder.Services.AddSingleton(sp => new RequestAudit(sp.GetRequiredService<ILoggerFactory>()));
        builder.Services.AddSingleton(sp => new KvService(runtime.Registry, TimeProvider.System, sp.GetRequiredService<ILogger<KvService>>(), runtime.PlaintextCache));
        builder.Services.AddSingleton(sp => new TransitService(runtime.Registry, TimeProvider.System, sp.GetRequiredService<ILogger<TransitService>>(), runtime.TransitKeyCache));
        builder.Services.AddSingleton(runtime.Vault!);
        builder.Services.AddSingleton(sp => new VaultTokenAuthenticator(runtime.Vault!));
        builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), runtime.Vault!, sp.GetRequiredService<ILogger<TransitRequestHandler>>()));
        builder.Services.AddSingleton<VaultRequestHandler>();
        await using WebApplication app = builder.Build();
        app.MapVaultApi();
        await app.StartAsync(Ct);
        try
        {
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            Assert.StartsWith("https://", address, StringComparison.Ordinal);
            using SocketsHttpHandler handler = new();
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
            handler.SslOptions.CertificateChainPolicy.CustomTrustStore.Add(pki.TrustAnchor);
            using HttpClient http = new(handler) { BaseAddress = new Uri(address) };
            http.DefaultRequestHeaders.Add("X-Vault-Token", token);

            Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync(new Uri("/v1/transit/keys/wired", UriKind.Relative), new { }, Ct)).StatusCode);
            string plaintext = Convert.ToBase64String("wired-transit-plaintext"u8);
            HttpResponseMessage encrypted = await http.PostAsJsonAsync(new Uri("/v1/transit/encrypt/wired", UriKind.Relative), new { plaintext }, Ct);
            Assert.Equal(HttpStatusCode.OK, encrypted.StatusCode);
            string ciphertext = (await encrypted.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("data").GetProperty("ciphertext").GetString()!;
            Assert.StartsWith("vault:v1:", ciphertext, StringComparison.Ordinal);

            Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync(new Uri("/v1/transit/keys/wired/rotate", UriKind.Relative), new { }, Ct)).StatusCode);
            HttpResponseMessage decrypted = await http.PostAsJsonAsync(new Uri("/v1/transit/decrypt/wired", UriKind.Relative), new { ciphertext }, Ct);
            Assert.Equal(HttpStatusCode.OK, decrypted.StatusCode);
            Assert.Equal(plaintext, (await decrypted.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("data").GetProperty("plaintext").GetString());
        }
        finally
        {
            await app.StopAsync(CancellationToken.None);
            Dispose(runtime);
        }
    }

    public void Dispose()
    {
        pki.Dispose();
        Directory.Delete(dir, recursive: true);
    }

    private static void Dispose(GatewayRuntime runtime)
    {
        foreach (IDisposable d in runtime.Disposables)
        {
            d.Dispose();
        }
    }

    private GatewayConfiguration Config()
    {
        GatewayConfiguration config = new() { Mode = "Development" };
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "InMemory" };
        config.Backends["dev"] = new BackendConfiguration();
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "dev", MetadataStore = "meta" };
        config.Kmip.CertificatePath = Path.Combine(dir, "server.pem");
        config.Kmip.CertificateKeyPath = Path.Combine(dir, "server.key");
        config.Kmip.TrustedClientCaPaths.Add(Path.Combine(dir, "ca.pem"));
        config.Kmip.ClientRules.Add(new ClientRuleConfiguration { Name = "pg", Namespace = "pg-a", SubjectCommonName = "pg-tde-1" });
        config.Vault.Url = "http://127.0.0.1:0";
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde", Namespace = "pg-a" });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "pg", Namespace = "pg-a", TokenHash = new string('a', 64) });
        return config;
    }
}
