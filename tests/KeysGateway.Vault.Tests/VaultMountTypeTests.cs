using System.Net;
using System.Text;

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

namespace KeysGateway.Vault.Tests;

/// <summary>
/// The type of a mount is the type it has in the token's own namespace: mounts of the same path in other namespaces
/// change neither the routing nor the operation class. A host without the Transit handler serves KV unchanged.
/// </summary>
public sealed class VaultMountTypeTests
{
    private const GatewayPermissions FullPermissions =
        GatewayPermissions.TransitClient | GatewayPermissions.DatabaseClient | GatewayPermissions.Create | GatewayPermissions.Locate
        | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy;

    private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 90))];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Kv_mount_in_one_namespace_and_Transit_mount_of_the_same_path_in_another_are_classed_by_the_tokens_namespace()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, withTransit: true, (options, a, b) =>
        {
            options.Mounts.Add(new KvMount("secret", a, KvWritePolicy.Versioned));
            options.TransitMounts.Add(new TransitMount("secret", b));
        });

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/secret/data/app", host.TokenA, "{\"data\":{\"k\":\"v\"}}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app", host.TokenA));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/secret/keys/k", host.TokenB, "{}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/keys/k", host.TokenB));

        Assert.Equal(
            [("a", "kv-data-write"), ("a", "kv-data-read"), ("b", "transit-key-create"), ("b", "transit-key-read")],
            Audited(logs));
    }

    [Fact]
    public async Task Longer_Kv_mount_in_another_namespace_under_a_Transit_path_does_not_change_the_class()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, withTransit: true, (options, a, b) =>
        {
            options.TransitMounts.Add(new TransitMount("transit", a));
            options.Mounts.Add(new KvMount("transit/keys", b, KvWritePolicy.Versioned));
        });

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/transit/keys/k", host.TokenA, "{}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/transit/keys/k", host.TokenA));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/transit/keys/data/app", host.TokenB, "{\"data\":{\"k\":\"v\"}}"));

        Assert.Equal(
            [("a", "transit-key-create"), ("a", "transit-key-read"), ("b", "kv-data-write")],
            Audited(logs));
    }

    [Fact]
    public async Task Host_without_the_Transit_handler_serves_Kv_and_answers_Transit_paths_like_an_unknown_endpoint()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, withTransit: false, (options, a, _) =>
        {
            options.Mounts.Add(new KvMount("secret", a, KvWritePolicy.Versioned));
            options.TransitMounts.Add(new TransitMount("transit", a));
        });

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/secret/data/app", host.TokenA, "{\"data\":{\"k\":\"v\"}}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app", host.TokenA));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Post, "/v1/transit/keys/k", host.TokenA, "{}"));

        Assert.Contains(logs.Entries, e => e.EventId == 4108 && e.Level == LogLevel.Debug
            && e.Message.Contains("POST transit/keys/k on mount transit answered 404", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);
    }

    private static (string Principal, string Operation)[] Audited(CollectingLoggerFactory logs)
        => [.. logs.For(RequestAudit.Category).Select(e => e.Message).Select(m => (Field(m, "principal"), Field(m, "operation")))];

    private static string Field(string message, string name)
    {
        int start = message.IndexOf(name + "=", StringComparison.Ordinal) + name.Length + 1;
        int end = message.IndexOf(' ', start);
        return end < 0 ? message[start..] : message[start..end];
    }

    private sealed class Host : IAsyncDisposable
    {
        private readonly WebApplication app;
        private readonly DevelopmentKeyProtector protector;
        private readonly HttpClient http;

        private Host(WebApplication app, DevelopmentKeyProtector protector, HttpClient http, string tokenA, string tokenB)
        {
            this.app = app;
            this.protector = protector;
            this.http = http;
            TokenA = tokenA;
            TokenB = tokenB;
        }

        public string TokenA { get; }

        public string TokenB { get; }

        public static async Task<Host> StartAsync(ILoggerFactory logs, bool withTransit, Action<VaultApiOptions, NamespaceId, NamespaceId> mounts)
        {
            NamespaceId a = NamespaceId.Parse("pg-a");
            NamespaceId b = NamespaceId.Parse("pg-b");
            DevelopmentKeyProtector protector = new();
            NamespaceRegistry registry = new(
            [
                new GatewayNamespace(a, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions()),
                new GatewayNamespace(b, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions()),
            ]);
            VaultApiOptions options = new() { TokenPepper = Pepper };
            mounts(options, a, b);
            string tokenA = VaultTokens.Create();
            string tokenB = VaultTokens.Create();
            // Each token names every mount of its namespace: Transit mounts are reached only when named.
            foreach ((string name, string token, NamespaceId ns) in (ReadOnlySpan<(string, string, NamespaceId)>)[("a", tokenA, a), ("b", tokenB, b)])
            {
                VaultTokenEntry entry = new() { Name = name, TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = FullPermissions };
                foreach (string path in options.Mounts.Where(m => m.Namespace == ns).Select(m => m.Path).Concat(options.TransitMounts.Where(m => m.Namespace == ns).Select(m => m.Path)))
                {
                    entry.Mounts.Add(path);
                }

                options.Tokens.Add(entry);
            }

            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, logs.CreateLogger<KvService>()));
            if (withTransit)
            {
                builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, logs.CreateLogger<TransitService>()));
                builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, logs.CreateLogger<TransitRequestHandler>()));
            }

            builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
            builder.Services.AddSingleton(new RequestAudit(logs));
            builder.Services.AddSingleton(logs.CreateLogger<VaultRequestHandler>());
            builder.Services.AddSingleton<VaultRequestHandler>();
            WebApplication app = builder.Build();
            app.MapVaultApi();
            await app.StartAsync(Ct);
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return new Host(app, protector, new HttpClient { BaseAddress = new Uri(address) }, tokenA, tokenB);
        }

        public async Task<HttpStatusCode> SendAsync(HttpMethod method, string path, string token, string? body = null)
        {
            using HttpRequestMessage request = new(method, path);
            request.Headers.Add("X-Vault-Token", token);
            if (body is not null)
            {
                request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            }

            using HttpResponseMessage response = await http.SendAsync(request, Ct);
            return response.StatusCode;
        }

        public async ValueTask DisposeAsync()
        {
            http.Dispose();
            await app.StopAsync(CancellationToken.None);
            await app.DisposeAsync();
            protector.Dispose();
        }
    }
}
