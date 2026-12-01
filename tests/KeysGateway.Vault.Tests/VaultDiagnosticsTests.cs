using System.Net;
using System.Text;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.TestUtilities;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Vault.Tests;

/// <summary>Audit events and the per-principal rate limit of the Vault API.</summary>
public sealed class VaultDiagnosticsTests
{
    private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 50))];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Requests_are_audited_without_secret_values_and_probes_are_not()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, limiter: null);

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/secret/data/app/db", host.Token, "{\"data\":{\"password\":\"s3cr3t-value\"}}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", host.Token));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", "kgt.thisisnotavalidtokenthisisnotavalidtokenxx"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/sys/health", null));

        IReadOnlyList<CollectingLoggerFactory.LogEntry> audit = logs.For(RequestAudit.Category);
        Assert.Equal(3, audit.Count); // the health probe is not audited
        Assert.Contains("operation=kv-data-write", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("principal=app", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("namespace=pg-a", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("target=secret/data/app/db", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("outcome=success detail=200", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("operation=kv-data-read", audit[1].Message, StringComparison.Ordinal);
        Assert.Contains("principal=(unauthenticated)", audit[2].Message, StringComparison.Ordinal);
        Assert.Contains("outcome=denied detail=403", audit[2].Message, StringComparison.Ordinal);

        string all = string.Join("\n", logs.Entries.Select(e => e.Message));
        Assert.DoesNotContain("s3cr3t-value", all, StringComparison.Ordinal);
        Assert.DoesNotContain(host.Token, all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Over_the_limit_a_token_gets_429_with_retry_after()
    {
        using CollectingLoggerFactory logs = new();
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 2);
        await using Host host = await Host.StartAsync(logs, limiter);

        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/a", host.Token));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/a", host.Token));
        using HttpRequestMessage third = new(HttpMethod.Get, "/v1/secret/data/a");
        third.Headers.Add("X-Vault-Token", host.Token);
        using HttpResponseMessage response = await host.Http.SendAsync(third, Ct);
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(1), response.Headers.RetryAfter?.Delta);
        Assert.Contains("rate limit quota exceeded", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

        // Probes are never rate limited.
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/sys/health", null));
        Assert.Contains(logs.For(RequestAudit.Category), e => e.Message.Contains("outcome=rate_limited detail=429", StringComparison.Ordinal));
    }

    private sealed class Host : IAsyncDisposable
    {
        private readonly WebApplication app;
        private readonly DevelopmentKeyProtector protector;

        private Host(WebApplication app, DevelopmentKeyProtector protector, HttpClient http, string token)
        {
            this.app = app;
            this.protector = protector;
            Http = http;
            Token = token;
        }

        public HttpClient Http { get; }

        public string Token { get; }

        public static async Task<Host> StartAsync(ILoggerFactory logs, PrincipalRateLimiter? limiter)
        {
            NamespaceId ns = NamespaceId.Parse("pg-a");
            DevelopmentKeyProtector protector = new();
            NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions())]);
            string token = VaultTokens.Create();
            VaultApiOptions options = new() { TokenPepper = Pepper };
            options.Mounts.Add(new KvMount("secret", ns, KvWritePolicy.Versioned));
            options.Tokens.Add(new VaultTokenEntry { Name = "app", TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = GatewayPermissions.DatabaseClient });

            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, NullLogger<KvService>.Instance));
            builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
            builder.Services.AddSingleton(new RequestAudit(logs));
            if (limiter is not null)
            {
                builder.Services.AddSingleton(limiter);
            }

            builder.Services.AddSingleton<VaultRequestHandler>();
            WebApplication app = builder.Build();
            app.MapVaultApi();
            await app.StartAsync(Ct);
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return new Host(app, protector, new HttpClient { BaseAddress = new Uri(address) }, token);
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

        public async ValueTask DisposeAsync()
        {
            Http.Dispose();
            await app.StopAsync(CancellationToken.None);
            await app.DisposeAsync();
            protector.Dispose();
        }
    }
}
