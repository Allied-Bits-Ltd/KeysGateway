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

        string all = string.Join("\n", logs.Entries.Select(e => e.Text));
        Assert.DoesNotContain("s3cr3t-value", all, StringComparison.Ordinal);
        Assert.DoesNotContain(host.Token, all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_path_with_spaces_and_equals_signs_cannot_forge_audit_fields()
    {
        // "/v1/other/x outcome=Success detail=200" put forged fields ahead of the
        // real ones, and a long path pushed the real outcome past the syslog message limit.
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, limiter: null);
        string path = "/v1/nomount/x%20outcome=success%20detail=200" + new string('p', 3000);
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, path, host.Token));

        CollectingLoggerFactory.LogEntry audit = Assert.Single(logs.For(RequestAudit.Category));
        Assert.StartsWith("audit outcome=denied detail=403 ", audit.Message, StringComparison.Ordinal);
        Assert.Contains("target=\"nomount/x outcome=success detail=200ppp", audit.Message, StringComparison.Ordinal);
        Assert.True(audit.Message.Length < 600, audit.Message.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Routing_and_authentication_are_traced_without_tokens_or_secret_data()
    {
        using CollectingLoggerFactory logs = new();
        await using Host host = await Host.StartAsync(logs, limiter: null);
        string otherToken = VaultTokens.Create();

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Post, "/v1/secret/data/app/db?x=hidden-query-value", host.Token, "{\"data\":{\"field-name-in-data\":\"s3cr3t-value\"},\"options\":{}}"));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", host.Token));
        Assert.Equal(HttpStatusCode.NotFound, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/none", host.Token));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/other/data/x", host.Token));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", otherToken));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", "not-a-token"));
        Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/app/db", null));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/sys/health", null));

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int id in (int[])[4100, 4102, 4103, 4106, 4107, 4115, 4116, 4120, 4121, 4122, 4123])
        {
            Assert.Contains(entries, e => e.EventId == id);
        }

        Assert.Contains(entries, e => e.EventId == 4120 && e.Message.Contains("configured token app", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4106 && e.Message.Contains("mount secret", StringComparison.Ordinal) && e.Message.Contains("secret path app/db", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4115 && e.Message.Contains("[data, options], 1 fields in data", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4100 && e.Message.Contains("query parameters [x]", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4103 && e.Message.Contains("status 200", StringComparison.Ordinal));

        string all = string.Join("\n", entries.Select(e => e.Text));
        Assert.DoesNotContain("s3cr3t-value", all, StringComparison.Ordinal);
        Assert.DoesNotContain("field-name-in-data", all, StringComparison.Ordinal);
        Assert.DoesNotContain("hidden-query-value", all, StringComparison.Ordinal);
        Assert.DoesNotContain(host.Token, all, StringComparison.Ordinal);
        Assert.DoesNotContain(otherToken, all, StringComparison.Ordinal);
        Assert.DoesNotContain(host.Token[VaultTokens.Prefix.Length..], all, StringComparison.Ordinal);
        Assert.DoesNotContain(VaultTokens.Hash(Pepper, host.Token), all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refusals_without_a_token_and_rate_limited_requests_do_not_flood_the_audit_trail()
    {
        // Invalid paths skipped the rate limit, and every refusal was audited one by one.
        using CollectingLoggerFactory logs = new();
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 2);
        await using Host host = await Host.StartAsync(logs, limiter);

        List<HttpStatusCode> statuses = [];
        for (int i = 0; i < 20; i++)
        {
            statuses.Add(await host.SendAsync(HttpMethod.Get, "/v1/../etc", null));
            statuses.Add(await host.SendAsync(HttpMethod.Get, "/v1/secret/data/a", "kgt.thisisnotavalidtokenthisisnotavalidtokenxx"));
        }

        Assert.Contains(HttpStatusCode.TooManyRequests, statuses); // invalid paths are rate limited too
        IReadOnlyList<CollectingLoggerFactory.LogEntry> audit = logs.For(RequestAudit.Category);
        Assert.True(audit.Count <= 4, string.Join("\n", audit.Select(e => e.Message))); // at most one per outcome and client
        Assert.True(logs.Entries.Count(e => e.EventId is 4001 or 4010) <= 2); // the warnings likewise
    }

    [Fact]
    public async Task A_request_whose_client_went_away_is_audited_as_cancelled()
    {
        // It was audited as success/200.
        using CollectingLoggerFactory logs = new();
        NamespaceId ns = NamespaceId.Parse("pg-a");
        using DevelopmentKeyProtector protector = new();
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions())]);
        string token = VaultTokens.Create();
        VaultApiOptions options = new() { TokenPepper = Pepper };
        options.Mounts.Add(new KvMount("secret", ns, KvWritePolicy.Versioned));
        options.Tokens.Add(new VaultTokenEntry { Name = "app", TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = GatewayPermissions.DatabaseClient });
        using KvService kv = new(registry, TimeProvider.System, NullLogger<KvService>.Instance);
        VaultRequestHandler handler = new(
            kv,
            new VaultTokenAuthenticator(options),
            options,
            logs.CreateLogger<VaultRequestHandler>(),
            new RequestAudit(logs));

        Microsoft.AspNetCore.Http.DefaultHttpContext context = new();
        context.Request.Method = "GET";
        context.Request.Path = "/v1/secret/data/x";
        context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget = "/v1/secret/data/x";
        context.Request.Headers["X-Vault-Token"] = token;
        context.RequestAborted = new CancellationToken(canceled: true);
        context.Response.Body = new MemoryStream();
        _ = await Record.ExceptionAsync(() => handler.HandleAsync(context));

        CollectingLoggerFactory.LogEntry audit = Assert.Single(logs.For(RequestAudit.Category));
        Assert.StartsWith("audit outcome=cancelled ", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_decrypt_whose_client_went_away_after_the_answer_started_is_audited_as_success()
    {
        // The client reset the connection while the plaintext was being sent: it had the plaintext, but the decrypt was
        // audited as cancelled because the request-aborted token was set by the time the audit was written.
        using CollectingLoggerFactory logs = new();
        NamespaceId ns = NamespaceId.Parse("pg-a");
        using DevelopmentKeyProtector protector = new();
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions())]);
        string token = VaultTokens.Create();
        VaultApiOptions options = new() { TokenPepper = Pepper };
        options.TransitMounts.Add(new TransitMount("transit", ns));
        VaultTokenEntry entry = new()
        {
            Name = "app", TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = GatewayPermissions.TransitClient | GatewayPermissions.Create,
        };
        entry.Mounts.Add("transit");
        options.Tokens.Add(entry);
        using KvService kv = new(registry, TimeProvider.System, NullLogger<KvService>.Instance);
        using TransitService transit = new(registry, TimeProvider.System, NullLogger<TransitService>.Instance);
        VaultRequestHandler handler = new(
            kv,
            new VaultTokenAuthenticator(options),
            options,
            logs.CreateLogger<VaultRequestHandler>(),
            new RequestAudit(logs),
            transit: new TransitRequestHandler(transit, options, NullLogger<TransitRequestHandler>.Instance));
        string plaintext = Convert.ToBase64String(Encoding.UTF8.GetBytes("s3cr3t-value"));

        using CancellationTokenSource notAborted = new();
        (Microsoft.AspNetCore.Http.DefaultHttpContext encrypt, ResettingBody encrypted) = TransitContext("encrypt", token, $"{{\"plaintext\":\"{plaintext}\"}}", notAborted, reset: false);
        await handler.HandleAsync(encrypt);
        string ciphertext = System.Text.Json.JsonDocument.Parse(encrypted.ToArray()).RootElement.GetProperty("data").GetProperty("ciphertext").GetString()!;

        // The reset arrives while the answer is written; the handler finishes normally.
        using CancellationTokenSource aborted = new();
        (Microsoft.AspNetCore.Http.DefaultHttpContext decrypt, ResettingBody decrypted) = TransitContext("decrypt", token, $"{{\"ciphertext\":\"{ciphertext}\"}}", aborted, reset: true);
        await handler.HandleAsync(decrypt);

        Assert.True(decrypt.RequestAborted.IsCancellationRequested);
        Assert.Contains(plaintext, Encoding.UTF8.GetString(decrypted.ToArray()), StringComparison.Ordinal);
        IReadOnlyList<CollectingLoggerFactory.LogEntry> audit = logs.For(RequestAudit.Category);
        Assert.Equal(2, audit.Count);
        Assert.Contains("operation=transit-decrypt", audit[1].Message, StringComparison.Ordinal);
        Assert.StartsWith("audit outcome=success detail=200 ", audit[1].Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains("s3cr3t-value", StringComparison.Ordinal) || e.Text.Contains(plaintext, StringComparison.Ordinal));

        // A reset before the handler finished stays cancelled: the decrypt may not have been answered.
        using CancellationTokenSource early = new();
        await early.CancelAsync();
        (Microsoft.AspNetCore.Http.DefaultHttpContext before, _) = TransitContext("decrypt", token, $"{{\"ciphertext\":\"{ciphertext}\"}}", early, reset: false);
        _ = await Record.ExceptionAsync(() => handler.HandleAsync(before));
        Assert.StartsWith("audit outcome=cancelled ", logs.For(RequestAudit.Category)[2].Message, StringComparison.Ordinal);
    }

    // A request to a Transit endpoint whose answer goes to a ResettingBody.
    private static (Microsoft.AspNetCore.Http.DefaultHttpContext Context, ResettingBody Body) TransitContext(
        string endpoint, string token, string json, CancellationTokenSource aborted, bool reset)
    {
        Microsoft.AspNetCore.Http.DefaultHttpContext context = new();
        StartedResponse response = new();
        context.Features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseFeature>(response);
        context.Request.Method = "POST";
        context.Request.Path = "/v1/transit/" + endpoint + "/k";
        context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget = "/v1/transit/" + endpoint + "/k";
        context.Request.Headers["X-Vault-Token"] = token;
        context.Request.ContentType = "application/json";
        byte[] body = Encoding.UTF8.GetBytes(json);
        context.Request.ContentLength = body.Length;
        context.Request.Body = new MemoryStream(body);
        context.RequestAborted = aborted.Token;
        ResettingBody answer = new(response, reset ? aborted : null);
        context.Response.Body = answer;
        return (context, answer);
    }

    // The response feature of a server: the answer has started once its first bytes are written.
    private sealed class StartedResponse : Microsoft.AspNetCore.Http.Features.HttpResponseFeature
    {
        public bool Started { get; set; }

        public override bool HasStarted => Started;
    }

    // The response body of a connection that the client resets as soon as the answer starts to arrive.
    private sealed class ResettingBody(StartedResponse response, CancellationTokenSource? reset) : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count)
        {
            Start();
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Start();
            base.Write(buffer);
        }

        // As Kestrel does after a reset, writes and flushes complete without an error, whatever the token says.
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        private void Start()
        {
            response.Started = true;
            reset?.Cancel();
        }
    }

    [Fact]
    public async Task A_burst_of_refusals_followed_by_silence_is_reported_when_its_window_ends()
    {
        // The number left out was reported only with the next refusal of the same client, so a
        // burst followed by silence never showed up in the audit trail.
        using CollectingLoggerFactory logs = new();
        // The four refusals must fall into one window, also on a slow machine: a window of 300 ms could end between
        // them. The waits below are longer than the window, so its end is never missed.
        TimeSpan window = TimeSpan.FromSeconds(2);
        await using Host host = await Host.StartAsync(logs, limiter: null, refusalInterval: window);
        const string Wrong = "kgt.thisisnotavalidtokenthisisnotavalidtokenxx";
        for (int i = 0; i < 4; i++)
        {
            Assert.Equal(HttpStatusCode.Forbidden, await host.SendAsync(HttpMethod.Get, "/v1/secret/data/a", Wrong));
        }

        Assert.Single(logs.For(RequestAudit.Category), e => e.Message.Contains("outcome=denied", StringComparison.Ordinal));
        await Task.Delay(window + TimeSpan.FromMilliseconds(200), Ct);

        // Any later request, here a probe of another kind, reports the count once.
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/sys/health", null));
        CollectingLoggerFactory.LogEntry summary = Assert.Single(logs.For(RequestAudit.Category), e => e.Message.Contains("suppressed=3", StringComparison.Ordinal));
        Assert.Contains("outcome=denied", summary.Message, StringComparison.Ordinal);
        Assert.Contains("principal=(unauthenticated)", summary.Message, StringComparison.Ordinal);
        Assert.Contains("remote=127.0.0.1", summary.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("thisisnotavalidtoken", summary.Message, StringComparison.Ordinal);
        await Task.Delay(window + TimeSpan.FromMilliseconds(200), Ct);
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync(HttpMethod.Get, "/v1/sys/health", null));
        Assert.Single(logs.For(RequestAudit.Category), e => e.Message.Contains("suppressed=", StringComparison.Ordinal));
    }

    [Fact]
    public void Anonymous_clients_have_a_bucket_per_address_and_ipv6_network()
    {
        // Unauthenticated requests are limited per address (IPv6 per /64), so one client that
        // exhausts its bucket does not lock out other clients without a token, and changing the interface identifier of
        // an IPv6 address does not give a new bucket.
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 1);
        Assert.True(limiter.TryAcquire("vault", null, "10.0.0.5"));
        Assert.False(limiter.TryAcquire("vault", null, "10.0.0.5"));
        Assert.True(limiter.TryAcquire("vault", null, "10.0.0.6"));
        Assert.True(limiter.TryAcquire("vault", "token-app", "10.0.0.5")); // a token has its own bucket
        Assert.True(limiter.TryAcquire("kmip", null, "10.0.0.5:5696")); // and so has the other protocol
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:1:2::1"));
        Assert.False(limiter.TryAcquire("vault", null, "2001:db8:1:2:ffff::9"));
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:1:3::1"));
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

        public static async Task<Host> StartAsync(ILoggerFactory logs, PrincipalRateLimiter? limiter, TimeSpan? refusalInterval = null)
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
            builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, NullLogger<TransitService>.Instance));
            builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, NullLogger<TransitRequestHandler>.Instance));
            builder.Services.AddSingleton(new VaultTokenAuthenticator(options) { Logger = logs.CreateLogger<VaultTokenAuthenticator>() });
            builder.Services.AddSingleton(new RequestAudit(logs));
            builder.Services.AddSingleton(logs.CreateLogger<VaultRequestHandler>());
            if (limiter is not null)
            {
                builder.Services.AddSingleton(limiter);
            }

            if (refusalInterval is { } interval)
            {
                builder.Services.AddSingleton(sp => new VaultRequestHandler(
                    sp.GetRequiredService<KvService>(),
                    sp.GetRequiredService<VaultTokenAuthenticator>(),
                    options,
                    sp.GetRequiredService<ILogger<VaultRequestHandler>>(),
                    sp.GetRequiredService<RequestAudit>(),
                    limiter)
                {
                    RefusalInterval = interval,
                });
            }
            else
            {
                builder.Services.AddSingleton<VaultRequestHandler>();
            }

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
