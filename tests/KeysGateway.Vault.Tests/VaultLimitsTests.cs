using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.TestUtilities;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Vault.Tests;

/// <summary>Connection and concurrency limits, the anonymous rate limit, operation names and body handling of the Vault API.</summary>
public sealed class VaultLimitsTests
{
    private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 90))];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Connections_over_the_per_address_limit_are_refused_and_logged_once_per_window()
    {
        // One host without credentials could hold every connection of the Vault listener, and
        // each refused connection was a warning of its own.
        using CollectingLoggerFactory logs = new();
        ConnectionLimiter limiter = new("vault", 100, 2, logs.CreateLogger<ConnectionLimiter>(), TimeSpan.FromMilliseconds(300));
        IPAddress flooder = IPAddress.Parse("10.0.0.5");
        Assert.True(limiter.TryAcquire(flooder, out string first));
        Assert.True(limiter.TryAcquire(flooder, out _));
        for (int i = 0; i < 5; i++)
        {
            Assert.False(limiter.TryAcquire(flooder, out _));
        }

        Assert.True(limiter.TryAcquire(IPAddress.Parse("10.0.0.6"), out _)); // other clients are not affected
        Assert.Equal(3, limiter.OpenConnections);

        // An IPv6 host counts by its /64 network, whatever its interface identifiers.
        Assert.True(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:2::1"), out _));
        Assert.True(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:2::ffff"), out _));
        Assert.False(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:2:abcd::1"), out _));
        Assert.True(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:3::1"), out _));

        // A closed connection gives its slot back.
        limiter.Release(first);
        Assert.True(limiter.TryAcquire(flooder, out _));

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 4126 && e.Message.Contains("10.0.0.5", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Contains("address-limit", refused.Message, StringComparison.Ordinal);
        Assert.Contains("vault", refused.Message, StringComparison.Ordinal);
        Assert.Single(logs.Entries, e => e.EventId == 4126 && e.Message.Contains("2001:db8:1:2::/64", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 4128 && e.Level == LogLevel.Trace);

        // Once the window is over, the refusals that were only counted are reported with the next connection.
        await Task.Delay(400, Ct);
        Assert.True(limiter.TryAcquire(IPAddress.Parse("10.0.0.7"), out _));
        CollectingLoggerFactory.LogEntry counted = Assert.Single(logs.Entries, e => e.EventId == 4127 && e.Message.Contains("10.0.0.5", StringComparison.Ordinal));
        Assert.StartsWith("4 more connections", counted.Message, StringComparison.Ordinal);
        Assert.Equal(LogLevel.Warning, counted.Level);
    }

    [Fact]
    public void The_listener_total_is_bounded_too()
    {
        using CollectingLoggerFactory logs = new();
        ConnectionLimiter limiter = new("health", 2, 2, logs.CreateLogger<ConnectionLimiter>());
        Assert.True(limiter.TryAcquire(IPAddress.Parse("10.0.0.1"), out _));
        Assert.True(limiter.TryAcquire(IPAddress.Parse("10.0.0.2"), out _));
        Assert.False(limiter.TryAcquire(IPAddress.Parse("10.0.0.3"), out _));
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 4126);
        Assert.Contains("connection-limit", refused.Message, StringComparison.Ordinal);
        Assert.Contains("health", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_that_floods_the_vault_port_does_not_lock_out_the_health_endpoint()
    {
        // Kestrel's MaxConcurrentConnections was shared by the Vault and health listeners.
        using CollectingLoggerFactory logs = new();
        ConnectionLimiter vault = new("vault", 100, 3, logs.CreateLogger<ConnectionLimiter>());
        ConnectionLimiter health = new("health", 16, 4, logs.CreateLogger<ConnectionLimiter>());
        int vaultPort = FreePort();
        int healthPort = FreePort();
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, vaultPort, listen => listen.Use(vault.Apply));
            kestrel.Listen(IPAddress.Loopback, healthPort, listen => listen.Use(health.Apply));
        });
        await using WebApplication app = builder.Build();
        app.MapGet("/health/live", () => "ok");
        app.MapGet("/v1/sys/health", () => "ok");
        await app.StartAsync(Ct);

        // The flooding host holds its share of the Vault listener with connections that send nothing.
        List<TcpClient> held = [];
        try
        {
            for (int i = 0; i < 3; i++)
            {
                TcpClient client = new();
                held.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, vaultPort, Ct);
            }

            await WaitUntilAsync(() => vault.OpenConnections == 3);

            // Further connections are closed at once, without waiting for the request-header timeout.
            for (int i = 0; i < 4; i++)
            {
                using TcpClient extra = new();
                await extra.ConnectAsync(IPAddress.Loopback, vaultPort, Ct);
                Assert.True(await ClosedByServerAsync(extra));
            }

            // The probes still answer.
            using HttpClient http = new();
            Assert.Equal("ok", await http.GetStringAsync(new Uri($"http://127.0.0.1:{healthPort}/health/live"), Ct));
            Assert.Single(logs.Entries, e => e.EventId == 4126);
        }
        finally
        {
            foreach (TcpClient client in held)
            {
                client.Dispose();
            }

            await app.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task A_token_with_too_many_requests_in_progress_gets_429()
    {
        // A token could have any number of requests in progress, each holding a body buffer.
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, o => o.MaxConcurrentRequestsPerToken = 1);

        // A write whose body has not arrived yet holds the token's only slot.
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<HttpStatusCode> pending = SendSlowAsync();

        // Routed (event 4106) comes after the slot is taken: before it, a second request could take the slot first.
        await WaitUntilAsync(() => logs.Entries.Any(e => e.EventId == 4106 && e.Message.Contains("secret/data/slow", StringComparison.Ordinal)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/other", host.Token));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/other", host.OtherToken)); // other tokens are not affected
        Assert.Equal(HttpStatusCode.TooManyRequests, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/other", host.Token));

        release.SetResult();
        Assert.Equal(HttpStatusCode.OK, await pending);

        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/other", host.Token)); // the slot is free again

        CollectingLoggerFactory.LogEntry busy = Assert.Single(logs.Entries, e => e.EventId == 4129);
        Assert.Equal(LogLevel.Warning, busy.Level);
        Assert.Contains("app", busy.Message, StringComparison.Ordinal);
        Assert.Contains("1 requests in progress", busy.Message, StringComparison.Ordinal);
        Assert.Contains(logs.For(RequestAudit.Category), e => e.Message.Contains("outcome=rate_limited detail=429", StringComparison.Ordinal));
        string all = string.Join("\n", logs.Entries.Select(e => e.Text));
        Assert.DoesNotContain(host.Token, all, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cr3t-value", all, StringComparison.Ordinal);

        async Task<HttpStatusCode> SendSlowAsync()
        {
            using HttpRequestMessage slow = new(HttpMethod.Post, "/v1/secret/data/slow");
            slow.Headers.Add("X-Vault-Token", host.Token);
            slow.Content = new GatedContent("{\"data\":", "{\"v\":\"s3cr3t-value\"}}", release.Task);
            using HttpResponseMessage response = await host.Http.SendAsync(slow, Ct);
            return response.StatusCode;
        }
    }

    [Fact]
    public async Task A_transit_request_takes_a_slot_of_its_token_too()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, o => o.MaxConcurrentRequestsPerToken = 1, otherPermissions: GatewayPermissions.TransitClient | GatewayPermissions.Create);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<HttpStatusCode> pending = SendSlowAsync();

        // Transit routing (event 4200) comes after the slot is taken.
        await WaitUntilAsync(() => logs.Entries.Any(e => e.EventId == 4200 && e.Message.Contains("transit/encrypt/k", StringComparison.Ordinal)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await host.SendAsync(HttpMethod.Get, "/v1/transit/keys/k", host.OtherToken));

        release.SetResult();
        Assert.Equal(HttpStatusCode.OK, await pending);
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/transit/keys/k", host.OtherToken));
        Assert.Single(logs.Entries, e => e.EventId == 4129);

        async Task<HttpStatusCode> SendSlowAsync()
        {
            using HttpRequestMessage slow = new(HttpMethod.Post, "/v1/transit/encrypt/k");
            slow.Headers.Add("X-Vault-Token", host.OtherToken);
            slow.Content = new GatedContent("{\"plaintext\":", "\"czNjcjN0LXZhbHVl\"}", release.Task);
            using HttpResponseMessage response = await host.Http.SendAsync(slow, Ct);
            return response.StatusCode;
        }
    }

    [Fact]
    public async Task A_transit_body_over_the_limit_gets_413()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, o => o.MaxRequestBodySize = 1024, otherPermissions: GatewayPermissions.TransitClient | GatewayPermissions.Create);
        string plaintext = Convert.ToBase64String(new byte[2048]);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, await host.SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", host.OtherToken, "{\"plaintext\":\"" + plaintext + "\"}"));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/transit/keys/k", host.OtherToken)); // nothing was created
    }

    [Fact]
    public void Unauthenticated_clients_also_share_one_global_bucket()
    {
        // Per-address buckets alone gave a client with many IPv6 networks an allowance per network.
        using CollectingLoggerFactory logs = new();
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 1, anonymousPermitsPerSecond: 1, anonymousBurst: 3) { Logger = logs.CreateLogger<PrincipalRateLimiter>() };
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:0:1::1"));
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:0:2::1"));
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:0:3::1"));
        Assert.False(limiter.TryAcquire("vault", null, "2001:db8:0:4::1")); // a fresh network, but the shared bucket is empty
        Assert.True(limiter.TryAcquire("vault", "token-app", "2001:db8:0:4::1")); // tokens keep their own buckets
        Assert.True(limiter.TryAcquire("kmip", null, "2001:db8:0:4::1")); // and the other protocol has its own shared bucket
        Assert.Contains(logs.Entries, e => e.EventId == 1400 && e.Message.Contains("vault|anon-all", StringComparison.Ordinal));

        using PrincipalRateLimiter defaults = new(permitsPerSecond: 50, burst: 100);
        Assert.Equal((200, 400), (defaults.AnonymousPermitsPerSecond, defaults.AnonymousBurst));
    }

    [Fact]
    public async Task Operations_are_named_by_the_mount_that_routes_them()
    {
        // The operation was taken from the first "data", "config" or similar segment of the raw
        // path, so a mount named "data" or "x/config" mislabelled the audit records.
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, mounts: ["data", "x/config"]);
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/data/data/a", host.Token, "{\"data\":{\"k\":\"v\"}}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/data/metadata/a", host.Token));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/x/config/data/b", host.Token));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/x/config/config", host.Token));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/data/metadata/a", "kgt.thisisnotavalidtokenthisisnotavalidtokenxx"));

        IReadOnlyList<CollectingLoggerFactory.LogEntry> audit = logs.For(RequestAudit.Category);
        Assert.Equal(5, audit.Count);
        Assert.Contains("operation=kv-data-write", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("operation=kv-metadata-read", audit[1].Message, StringComparison.Ordinal);
        Assert.Contains("operation=kv-data-read", audit[2].Message, StringComparison.Ordinal);
        Assert.Contains("operation=kv-config", audit[3].Message, StringComparison.Ordinal);
        Assert.Contains("operation=kv-metadata-read", audit[4].Message, StringComparison.Ordinal); // without a token, by the configured mounts
    }

    [Fact]
    public async Task The_mount_configuration_needs_the_read_metadata_permission()
    {
        // GET <mount>/config answered any token that could use the mount.
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, otherPermissions: GatewayPermissions.Create);
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/config", host.OtherToken));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/config", host.Token));
        Assert.Contains(logs.For(RequestAudit.Category), e => e.Message.Contains("principal=other", StringComparison.Ordinal) && e.Message.Contains("outcome=denied detail=403", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Secret_data_is_stored_compact_with_the_last_of_repeated_names_and_merge_patches_nest()
    {
        await using Host host = await Host.StartAsync(NullLoggerFactory.Instance);
        const string Path = "/v1/secret/data/shape";
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, Path, host.Token, "{ \"data\" : { \"a\" : \"1\", \"a\" : \"2\", \"n\" : { \"x\" : 1, \"x\" : 2 }, \"s\" : \"v\\u00e9<\" } }"));
        Assert.Equal("{\"a\":\"2\",\"n\":{\"x\":2},\"s\":\"v\\u00E9\\u003C\"}", await host.ReadDataAsync(Path));

        using HttpRequestMessage patch = new(HttpMethod.Patch, Path);
        patch.Headers.Add("X-Vault-Token", host.Token);
        patch.Content = new StringContent("{\"data\":{\"n\":{\"y\":3,\"x\":null},\"s\":null,\"t\":[1,{\"z\":null}],\"u\":{\"w\":null}}}", Encoding.UTF8);
        patch.Content.Headers.ContentType = new MediaTypeHeaderValue("application/merge-patch+json");
        using (HttpResponseMessage patched = await host.Http.SendAsync(patch, Ct))
        {
            Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        }

        Assert.Equal("{\"a\":\"2\",\"n\":{\"y\":3},\"t\":[1,{\"z\":null}],\"u\":{}}", await host.ReadDataAsync(Path));
    }

    private static int FreePort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    // Whether the server closes the connection (end of stream or reset) within 10 seconds, without any request sent.
    private static async Task<bool> ClosedByServerAsync(TcpClient client)
    {
        try
        {
            byte[] buffer = new byte[16];
            return await client.GetStream().ReadAsync(buffer, Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Ct) == 0;
        }
        catch (IOException)
        {
            return true;
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(condition());
    }

    // A body that sends its first part, then waits for the test before it sends the rest.
    private sealed class GatedContent(string first, string rest, Task gate) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(Encoding.UTF8.GetBytes(first));
            await stream.FlushAsync();
            await gate;
            await stream.WriteAsync(Encoding.UTF8.GetBytes(rest));
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class Host : IAsyncDisposable
    {
        private readonly WebApplication app;
        private readonly DevelopmentKeyProtector protector;

        private Host(WebApplication app, DevelopmentKeyProtector protector, HttpClient http, string token, string otherToken)
        {
            this.app = app;
            this.protector = protector;
            Http = http;
            Token = token;
            OtherToken = otherToken;
        }

        public HttpClient Http { get; }

        // Token "app" (database client permissions); token "other" (otherPermissions).
        public string Token { get; }

        public string OtherToken { get; }

        public static async Task<Host> StartAsync(
            ILoggerFactory logs, Action<VaultApiOptions>? configure = null, string[]? mounts = null, GatewayPermissions otherPermissions = GatewayPermissions.DatabaseClient)
        {
            NamespaceId ns = NamespaceId.Parse("pg-a");
            DevelopmentKeyProtector protector = new();
            NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions())]);
            string token = VaultTokens.Create();
            string otherToken = VaultTokens.Create();
            VaultApiOptions options = new() { TokenPepper = Pepper };
            foreach (string mount in mounts ?? ["secret"])
            {
                options.Mounts.Add(new KvMount(mount, ns, KvWritePolicy.Versioned));
            }

            options.TransitMounts.Add(new TransitMount("transit", ns));

            options.Tokens.Add(new VaultTokenEntry { Name = "app", TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = GatewayPermissions.DatabaseClient });
            VaultTokenEntry other = new() { Name = "other", TokenHash = VaultTokens.Hash(Pepper, otherToken), Namespace = ns, Permissions = otherPermissions };
            foreach (string path in options.Mounts.Select(m => m.Path).Append("transit"))
            {
                other.Mounts.Add(path); // Transit mounts are reached only when named
            }

            options.Tokens.Add(other);
            configure?.Invoke(options);

            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, NullLogger<KvService>.Instance));
            builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, NullLogger<TransitService>.Instance));
            builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, logs.CreateLogger<TransitRequestHandler>()));
            builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
            builder.Services.AddSingleton(new RequestAudit(logs));
            builder.Services.AddSingleton(logs.CreateLogger<VaultRequestHandler>());
            builder.Services.AddSingleton<VaultRequestHandler>();
            WebApplication app = builder.Build();
            app.MapVaultApi();
            await app.StartAsync(Ct);
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return new Host(app, protector, new HttpClient { BaseAddress = new Uri(address) }, token, otherToken);
        }

        public async Task<HttpStatusCode> SendAsync(HttpMethod method, string path, string? token, string? body = null)
        {
            using HttpRequestMessage request = new(method, path);
            if (token is not null)
            {
                request.Headers.Add("X-Vault-Token", token);
            }

            if (body is not null)
            {
                request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            }

            using HttpResponseMessage response = await Http.SendAsync(request, Ct);
            return response.StatusCode;
        }

        // The stored data of a secret, exactly as the API returns it.
        public async Task<string> ReadDataAsync(string path)
        {
            using HttpRequestMessage request = new(HttpMethod.Get, path);
            request.Headers.Add("X-Vault-Token", Token);
            using HttpResponseMessage response = await Http.SendAsync(request, Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using JsonDocument json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
            return json.RootElement.GetProperty("data").GetProperty("data").GetRawText();
        }

        public async ValueTask DisposeAsync()
        {
            Http.Dispose();
            await app.StopAsync(CancellationToken.None);
            await app.DisposeAsync();
            protector.Dispose();
        }
    }
}
