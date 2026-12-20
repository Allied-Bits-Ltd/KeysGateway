using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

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

/// <summary>
/// The Vault-compatible API over a real loopback Kestrel server, exercised with the exact requests pg_tde 2.3.0 sends
/// and with standard KV v2 client behaviour.
/// </summary>
public sealed class VaultApiTests : IAsyncLifetime
{
    private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
    private readonly CollectingLoggerFactory logs = new();
    private readonly string pgToken = VaultTokens.Create();
    private readonly string adminToken = VaultTokens.Create();
    private readonly string scopedToken = VaultTokens.Create();
    private readonly string transitToken = VaultTokens.Create();
    private readonly string bothToken = VaultTokens.Create();
    private readonly DevelopmentKeyProtector protector = new();
    private WebApplication app = null!;
    private HttpClient http = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        NamespaceId ns = NamespaceId.Parse("pg-a");
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions())]);
        VaultApiOptions options = new() { TokenPepper = Pepper };
        options.Mounts.Add(new KvMount("tde", ns, KvWritePolicy.WriteOnce) { Description = "pg_tde keys" });
        options.Mounts.Add(new KvMount("secret", ns, KvWritePolicy.Versioned));
        options.Mounts.Add(new KvMount("pgns/tde", ns, KvWritePolicy.WriteOnce));
        options.TransitMounts.Add(new TransitMount("transit", ns) { Description = "database keys" });
        options.Tokens.Add(new VaultTokenEntry { Name = "pg-tde", TokenHash = VaultTokens.Hash(Pepper, pgToken), Namespace = ns });
        options.Tokens.Add(new VaultTokenEntry
        {
            Name = "admin",
            TokenHash = VaultTokens.Hash(Pepper, adminToken),
            Namespace = ns,
            Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.ModifyAttributes,
        });
        VaultTokenEntry scoped = new() { Name = "scoped", TokenHash = VaultTokens.Hash(Pepper, scopedToken), Namespace = ns };
        scoped.Mounts.Add("secret");
        options.Tokens.Add(scoped);
        VaultTokenEntry transitScoped = new() { Name = "transit", TokenHash = VaultTokens.Hash(Pepper, transitToken), Namespace = ns };
        transitScoped.Mounts.Add("transit");
        options.Tokens.Add(transitScoped);
        VaultTokenEntry both = new() { Name = "both", TokenHash = VaultTokens.Hash(Pepper, bothToken), Namespace = ns };
        both.Mounts.Add("tde");
        both.Mounts.Add("transit");
        options.Tokens.Add(both);

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, NullLogger<KvService>.Instance));
        builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, NullLogger<TransitService>.Instance));
        builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, NullLogger<TransitRequestHandler>.Instance));
        builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
        builder.Services.AddSingleton(logs.CreateLogger<VaultRequestHandler>());
        builder.Services.AddSingleton<VaultRequestHandler>();
        app = builder.Build();
        app.MapVaultApi();
        await app.StartAsync(Ct);
        string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        http = new HttpClient { BaseAddress = new Uri(address) };
    }

    public async ValueTask DisposeAsync()
    {
        http.Dispose();
        await app.StopAsync(CancellationToken.None);
        await app.DisposeAsync();
        protector.Dispose();
        logs.Dispose();
    }

    [Fact]
    public async Task Pg_tde_validation_and_key_lifecycle()
    {
        string key = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i + 100)).ToArray());

        // R1: mount info; pg_tde reads data.type and data.options.version.
        (HttpStatusCode status, JsonElement mountInfo) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts/tde", pgToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("kv", mountInfo.GetProperty("data").GetProperty("type").GetString());
        Assert.Equal("2", mountInfo.GetProperty("data").GetProperty("options").GetProperty("version").GetString());

        // R2: list with no secrets yet: 404 is accepted by pg_tde.
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/tde/metadata/?list=true", pgToken)).Status);

        // R4: probe for an existing key: 404 for a never-existing key.
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/tde/data/pg_tde_principal_1", pgToken)).Status);

        // R5: create.
        (HttpStatusCode created, JsonElement write) = await SendAsync(HttpMethod.Post, "/v1/tde/data/pg_tde_principal_1", pgToken, $"{{\"data\":{{\"key\":\"{key}\"}}}}");
        Assert.Equal(HttpStatusCode.OK, created);
        Assert.Equal(1, write.GetProperty("data").GetProperty("version").GetInt32());

        // R3: fetch: $.data.data.key, byte for byte.
        (HttpStatusCode got, JsonElement read) = await SendAsync(HttpMethod.Get, "/v1/tde/data/pg_tde_principal_1", pgToken);
        Assert.Equal(HttpStatusCode.OK, got);
        Assert.Equal(key, read.GetProperty("data").GetProperty("data").GetProperty("key").GetString());

        // The key can never be overwritten on a write-once mount.
        (HttpStatusCode again, JsonElement error) = await SendAsync(HttpMethod.Post, "/v1/tde/data/pg_tde_principal_1", pgToken, "{\"data\":{\"key\":\"AAAA\"}}");
        Assert.Equal(HttpStatusCode.BadRequest, again);
        Assert.Contains("check-and-set", error.GetProperty("errors")[0].GetString(), StringComparison.Ordinal);

        // R2 again: now 200 with keys.
        (HttpStatusCode listed, JsonElement list) = await SendAsync(HttpMethod.Get, "/v1/tde/metadata/?list=true", pgToken);
        Assert.Equal(HttpStatusCode.OK, listed);
        Assert.Equal("pg_tde_principal_1", list.GetProperty("data").GetProperty("keys")[0].GetString());
    }

    [Fact]
    public async Task SysMounts_ListsTransitMount()
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts", bothToken);
        Assert.Equal(HttpStatusCode.OK, status);
        JsonElement transit = body.GetProperty("data").GetProperty("transit/");
        Assert.Equal("transit", transit.GetProperty("type").GetString());
        Assert.Equal("database keys", transit.GetProperty("description").GetString());
        Assert.Equal(JsonValueKind.Null, transit.GetProperty("options").ValueKind);
        Assert.StartsWith("transit_", transit.GetProperty("accessor").GetString(), StringComparison.Ordinal);
        Assert.Equal("kv", body.GetProperty("data").GetProperty("tde/").GetProperty("type").GetString());

        (_, JsonElement ui) = await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts", bothToken);
        Assert.Equal("transit", ui.GetProperty("data").GetProperty("secret").GetProperty("transit/").GetProperty("type").GetString());

        // A token with an empty mount list sees every KV mount but no Transit mount, which must be named.
        (_, JsonElement unscoped) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts", pgToken);
        Assert.False(unscoped.GetProperty("data").TryGetProperty("transit/", out _));
        Assert.True(unscoped.GetProperty("data").TryGetProperty("secret/", out _));

        // A token scoped to a KV mount does not see the Transit mount; one that names it sees only that.
        (_, JsonElement scopedBody) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts", scopedToken);
        Assert.False(scopedBody.GetProperty("data").TryGetProperty("transit/", out _));
        (_, JsonElement transitOnly) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts", transitToken);
        Assert.Equal(["transit/"], transitOnly.GetProperty("data").EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public async Task SysMountsPath_TransitMount()
    {
        (HttpStatusCode status, JsonElement info) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts/transit", bothToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("transit", info.GetProperty("data").GetProperty("type").GetString());
        Assert.Equal(JsonValueKind.Null, info.GetProperty("data").GetProperty("options").ValueKind);
        Assert.Equal("transit", info.GetProperty("type").GetString());

        (HttpStatusCode uiStatus, JsonElement ui) = await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts/transit/keys/k", bothToken);
        Assert.Equal(HttpStatusCode.OK, uiStatus);
        Assert.Equal("transit/", ui.GetProperty("data").GetProperty("path").GetString());
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/transit", transitToken)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/transit", scopedToken)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/transit", pgToken)).Status);
    }

    [Fact]
    public void TransitMountsFor_FollowsTheTokenMountList()
    {
        VaultTokenAuthenticator authenticator = app.Services.GetRequiredService<VaultTokenAuthenticator>();
        VaultApiOptions options = app.Services.GetRequiredService<VaultApiOptions>();
        Assert.Empty(authenticator.TransitMountsFor(options.Tokens.Single(t => t.Name == "pg-tde"))); // an empty list covers KV mounts only
        Assert.Equal(3, authenticator.MountsFor(options.Tokens.Single(t => t.Name == "pg-tde")).Count());
        Assert.Equal(["transit"], authenticator.TransitMountsFor(options.Tokens.Single(t => t.Name == "both")).Select(m => m.Path));
        Assert.Equal(["transit"], authenticator.TransitMountsFor(options.Tokens.Single(t => t.Name == "transit")).Select(m => m.Path));
        Assert.Empty(authenticator.TransitMountsFor(options.Tokens.Single(t => t.Name == "scoped")));
        Assert.Empty(authenticator.MountsFor(options.Tokens.Single(t => t.Name == "transit")));
    }

    [Theory]
    [InlineData("PUT", null)]
    [InlineData("POST", null)]
    [InlineData("PUT", "{\"increment\":60}")]
    [InlineData("POST", "{\"increment\":60}")]
    public async Task RenewSelf_PutAndPost_AnswerLikeLookupSelf(string method, string? body)
    {
        (HttpStatusCode status, JsonElement answer) = await SendAsync(new HttpMethod(method), "/v1/auth/token/renew-self", pgToken, body);
        Assert.Equal(HttpStatusCode.OK, status);
        JsonElement data = answer.GetProperty("data");
        Assert.Equal(0, data.GetProperty("ttl").GetInt32());
        Assert.False(data.GetProperty("renewable").GetBoolean());
        Assert.Equal("pg-tde", data.GetProperty("display_name").GetString());
        Assert.Equal("token", answer.GetProperty("mount_type").GetString());

        // Without a token it is refused like every other call.
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(new HttpMethod(method), "/v1/auth/token/renew-self", null, body)).Status);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("DELETE")]
    public async Task RenewSelf_OtherMethods_Are405(string method)
    {
        // As Vault: renew-self is an update; other methods are not served (verified against Vault 2.2.2).
        (HttpStatusCode status, JsonElement answer) = await SendAsync(new HttpMethod(method), "/v1/auth/token/renew-self", pgToken, null);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, status);
        Assert.Equal("unsupported operation", answer.GetProperty("errors")[0].GetString());

        // Logged as an unsupported method, not as a served system endpoint.
        Assert.Contains(logs.Entries, e => e.EventId == 4108 && e.Level == LogLevel.Debug
            && e.Message.Contains(method + " auth/token/renew-self", StringComparison.Ordinal) && e.Message.Contains("answered 405", StringComparison.Ordinal)
            && e.Message.Contains("token-renew-self", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains(method + " auth/token/renew-self", StringComparison.Ordinal) && e.Message.Contains("system endpoint", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Unknown_mount_gives_400_on_sys_mounts()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/DUMMY-MOUNT-PATH", pgToken)).Status);
    }

    [Fact]
    public async Task Documented_mount_path_with_extra_segments_resolves_by_longest_prefix()
    {
        (HttpStatusCode status, JsonElement info) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts/tde/data/global-key", pgToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("kv", info.GetProperty("data").GetProperty("type").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/tde/data/global-key/metadata/?list=true", pgToken)).Status);
    }

    [Fact]
    public async Task Percent_encoded_names_are_decoded_once_and_relative_segments_refused()
    {
        await SendAsync(HttpMethod.Post, "/v1/secret/data/my%20key%2Fpart", pgToken, "{\"data\":{\"value\":\"x\"}}");
        (HttpStatusCode status, JsonElement read) = await SendAsync(HttpMethod.Get, "/v1/secret/data/my key/part", pgToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("x", read.GetProperty("data").GetProperty("data").GetProperty("value").GetString());
        // HttpClient would canonicalize "%2E%2E" away; send the raw target as an attacker could.
        Uri raw = new(http.BaseAddress + "v1/secret/data/a/%2E%2E/b", new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using HttpRequestMessage traversal = new(HttpMethod.Get, raw);
        traversal.Headers.Add("X-Vault-Token", pgToken);
        using HttpResponseMessage traversalResponse = await http.SendAsync(traversal, Ct);
        Assert.Equal(HttpStatusCode.BadRequest, traversalResponse.StatusCode);
    }

    [Fact]
    public async Task Missing_wrong_and_bearer_tokens()
    {
        (HttpStatusCode missing, JsonElement body) = await SendAsync(HttpMethod.Get, "/v1/tde/data/x", null);
        Assert.Equal(HttpStatusCode.Forbidden, missing);
        Assert.Equal("permission denied", body.GetProperty("errors")[0].GetString());
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/tde/data/x", VaultTokens.Create())).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/tde/data/x", "s.notagatewaytoken")).Status);

        using HttpRequestMessage bearer = new(HttpMethod.Get, "/v1/tde/data/x");
        bearer.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pgToken);
        using HttpResponseMessage response = await http.SendAsync(bearer, Ct);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Token_scope_limits_mounts()
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/tde/data/x", scopedToken)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/tde", scopedToken)).Status);

        // The CLI's preflight: 403 for a mount outside the scope and for a missing mount alike (as OpenBao).
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts/tde", scopedToken)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts/nosuch", scopedToken)).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts/secret", scopedToken)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/secret/data/x", scopedToken)).Status);
    }

    [Fact]
    public async Task Vault_namespace_header_selects_within_the_token_scope()
    {
        (HttpStatusCode created, _) = await SendAsync(HttpMethod.Post, "/v1/tde/data/nk", pgToken, "{\"data\":{\"key\":\"QQ==\"}}", vaultNamespace: "pgns");
        Assert.Equal(HttpStatusCode.OK, created);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/pgns/tde/data/nk", pgToken)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/tde/data/nk", pgToken)).Status); // different mount
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/tde/data/nk", pgToken, vaultNamespace: "other")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/sys/mounts/tde", pgToken, vaultNamespace: "pgns")).Status);
    }

    [Fact]
    public async Task Versioned_mount_cas_versions_delete_undelete_metadata_and_patch()
    {
        string path = "/v1/secret/data/app";
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, path, adminToken, "{\"data\":{\"a\":\"1\"},\"options\":{\"cas\":0}}")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, path, adminToken, "{\"data\":{\"a\":\"x\"},\"options\":{\"cas\":0}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, path, adminToken, "{\"data\":{\"a\":\"2\",\"b\":\"keep\"},\"options\":{\"cas\":1}}")).Status);

        (_, JsonElement v1) = await SendAsync(HttpMethod.Get, path + "?version=1", adminToken);
        Assert.Equal("1", v1.GetProperty("data").GetProperty("data").GetProperty("a").GetString());

        // PATCH requires the merge-patch content type.
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, (await SendAsync(HttpMethod.Patch, path, adminToken, "{\"data\":{\"a\":\"3\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Patch, path, adminToken, "{\"data\":{\"a\":\"3\",\"b\":null}}", contentType: "application/merge-patch+json")).Status);
        (_, JsonElement patched) = await SendAsync(HttpMethod.Get, path, adminToken);
        Assert.Equal("3", patched.GetProperty("data").GetProperty("data").GetProperty("a").GetString());
        Assert.False(patched.GetProperty("data").GetProperty("data").TryGetProperty("b", out _));
        Assert.Equal(3, patched.GetProperty("data").GetProperty("metadata").GetProperty("version").GetInt32());

        // Soft delete: 404 with a body (data.data null, deletion_time set), then undelete.
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, path, adminToken)).Status);
        (HttpStatusCode deleted, JsonElement deletedBody) = await SendAsync(HttpMethod.Get, path, adminToken);
        Assert.Equal(HttpStatusCode.NotFound, deleted);
        Assert.Equal(JsonValueKind.Null, deletedBody.GetProperty("data").GetProperty("data").ValueKind);
        Assert.NotEqual(string.Empty, deletedBody.GetProperty("data").GetProperty("metadata").GetProperty("deletion_time").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Post, "/v1/secret/undelete/app", adminToken, "{\"versions\":[3]}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, path, adminToken)).Status);

        (HttpStatusCode metaStatus, JsonElement meta) = await SendAsync(HttpMethod.Get, "/v1/secret/metadata/app", adminToken);
        Assert.Equal(HttpStatusCode.OK, metaStatus);
        Assert.Equal(3, meta.GetProperty("data").GetProperty("current_version").GetInt32());
        Assert.Equal(3, meta.GetProperty("data").GetProperty("versions").EnumerateObject().Count());

        // Destroy is refused: no Destroy permission, and the namespace does not allow destruction.
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Post, "/v1/secret/destroy/app", adminToken, "{\"versions\":[1]}")).Status);

        (_, JsonElement config) = await SendAsync(HttpMethod.Get, "/v1/secret/config", adminToken);
        Assert.False(config.GetProperty("data").GetProperty("cas_required").GetBoolean());
    }

    [Fact]
    public async Task List_method_and_folders()
    {
        await SendAsync(HttpMethod.Post, "/v1/secret/data/f/one", pgToken, "{\"data\":{\"v\":\"1\"}}");
        await SendAsync(HttpMethod.Post, "/v1/secret/data/f/sub/two", pgToken, "{\"data\":{\"v\":\"2\"}}");
        (HttpStatusCode status, JsonElement list) = await SendAsync(new HttpMethod("LIST"), "/v1/secret/metadata/f", pgToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(["one", "sub/"], list.GetProperty("data").GetProperty("keys").EnumerateArray().Select(k => k.GetString()!).ToArray());
    }

    [Fact]
    public async Task Health_is_unauthenticated_and_responses_are_not_cached()
    {
        using HttpResponseMessage response = await http.GetAsync(new Uri("/v1/sys/health", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString(), StringComparison.Ordinal);

        // Seal status: unauthenticated; truthful (unsealed, no key shares, no Shamir claim).
        (HttpStatusCode sealStatus, JsonElement seal) = await SendAsync(HttpMethod.Get, "/v1/sys/seal-status", null);
        Assert.Equal(HttpStatusCode.OK, sealStatus);
        Assert.False(seal.GetProperty("sealed").GetBoolean());
        Assert.True(seal.GetProperty("initialized").GetBoolean());
        Assert.Equal("keysgateway", seal.GetProperty("type").GetString());
        Assert.Equal(0, seal.GetProperty("n").GetInt32());

        // Leader: unauthenticated; not an HA cluster.
        (HttpStatusCode leaderStatus, JsonElement leader) = await SendAsync(HttpMethod.Get, "/v1/sys/leader", null);
        Assert.Equal(HttpStatusCode.OK, leaderStatus);
        Assert.False(leader.GetProperty("ha_enabled").GetBoolean());
    }

    [Fact]
    public async Task Ui_mounts_identifies_kv_v2_for_the_cli()
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, "/v1/sys/internal/ui/mounts/secret/app", pgToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("secret/", body.GetProperty("data").GetProperty("path").GetString());
        Assert.Equal("2", body.GetProperty("data").GetProperty("options").GetProperty("version").GetString());
    }

    [Fact]
    public async Task Malformed_json_and_missing_data_are_400()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/data/bad", pgToken, "{not json")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/data/bad", pgToken, "{\"nodata\":1}")).Status);
    }

    [Fact]
    public async Task Malformed_json_shapes_are_400_not_unhandled_errors()
    {
        await SendAsync(HttpMethod.Post, "/v1/secret/data/shape", adminToken, "{\"data\":{\"a\":\"1\"}}");
        string[] bodies =
        [
            "[1]", // not an object
            "{\"versions\":[null]}",
            "{\"versions\":[\"x\"]}",
            "{\"versions\":{\"a\":1}}",
        ];
        foreach (string body in bodies)
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/delete/shape", adminToken, body)).Status);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/data/shape", adminToken, "{\"data\":[1,2]}")).Status);
        // A duplicated key is accepted with the last value, as Go's JSON decoder in Vault and OpenBao does.
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/secret/data/shape", adminToken, "{\"data\":{\"a\":\"1\",\"a\":\"2\"}}")).Status);

        // The Trace body summary ran for that request (counting the duplicated data fields must not change the answer).
        Assert.Contains(logs.Entries, e => e.EventId == 4115 && e.Level == LogLevel.Trace
            && e.Message.Contains("top-level fields [data], -1 fields in data", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/metadata/shape", adminToken, "{\"custom_metadata\":{\"k\":1}}")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, "/v1/secret/metadata/shape", adminToken, "{\"cas_required\":\"yes\"}")).Status);
        (HttpStatusCode status, JsonElement error) = await SendAsync(HttpMethod.Post, "/v1/secret/metadata/shape", adminToken, "{\"max_versions\":{\"x\":1}}");
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.True(error.TryGetProperty("errors", out _)); // the Vault error envelope, not a bare 500
    }

    [Fact]
    public async Task An_invalid_version_parameter_is_400_rather_than_the_latest_version()
    {
        await SendAsync(HttpMethod.Post, "/v1/secret/data/pinned", adminToken, "{\"data\":{\"a\":\"1\"}}");
        foreach (string version in (string[])["abc", "-1", "99999999999"])
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/v1/secret/data/pinned?version=" + version, adminToken)).Status);
        }

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/secret/data/pinned?version=1", adminToken)).Status);
    }

    [Fact]
    public async Task A_namespace_header_equal_to_a_mount_path_lists_nothing_instead_of_failing()
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, "/v1/sys/mounts", pgToken, vaultNamespace: "secret");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Empty(body.GetProperty("data").EnumerateObject());
    }

    [Theory]
    [InlineData(1_048_576L, 4097)] // a declared 1 MiB body gets no 1 MiB buffer before its bytes arrive
    [InlineData(100L, 101)]
    [InlineData(null, 4097)]
    [InlineData(0L, 1)]
    public void The_body_buffer_starts_small_whatever_the_client_declares(long? contentLength, int expected)
        => Assert.Equal(expected, VaultHttp.InitialBodyCapacity(contentLength, 1024 * 1024));

    [Fact]
    public async Task An_oversized_body_is_413()
    {
        string body = "{\"data\":{\"a\":\"" + new string('x', 1_100_000) + "\"}}";
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await SendAsync(HttpMethod.Post, "/v1/secret/data/big", adminToken, body)).Status);
    }

    [Theory]
    [InlineData("X-Vault-Wrap-TTL", "5m")]
    [InlineData("X-Vault-Wrap-Format", "base64")]
    public async Task Response_wrapping_is_refused_instead_of_answered_with_the_plain_secret(string header, string value)
    {
        // The client asked for a wrapping token; returning the secret would print it.
        const string Secret = "d3JhcC1tZS1zZWNyZXQ=";
        await SendAsync(HttpMethod.Post, "/v1/secret/data/wrapped", adminToken, $"{{\"data\":{{\"key\":\"{Secret}\"}}}}");
        foreach (string path in (string[])["/v1/secret/data/wrapped", "/v1/sys/mounts", "/v1/auth/token/lookup-self"])
        {
            (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, path, adminToken, header: (header, value));
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal("response wrapping is not supported", body.GetProperty("errors")[0].GetString());
            Assert.DoesNotContain(Secret, body.GetRawText(), StringComparison.Ordinal);
        }

        // Without a valid token the answer stays 403, as before.
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/v1/secret/data/wrapped", null, header: (header, value))).Status);
    }

    [Fact]
    public async Task A_non_zero_delete_version_after_is_refused()
    {
        // Automatic deletion of versions is not implemented, so it must not be accepted silently.
        foreach (string value in (string[])["\"3h\"", "10", "\"1s\""])
        {
            (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Post, "/v1/secret/metadata/dva", adminToken, "{\"delete_version_after\":" + value + "}");
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Contains("delete_version_after", body.GetProperty("errors")[0].GetString(), StringComparison.Ordinal);
        }

        foreach (string value in (string[])["\"0s\"", "0", "null"])
        {
            Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Post, "/v1/secret/metadata/dva", adminToken, "{\"delete_version_after\":" + value + "}")).Status);
        }
    }

    [Fact]
    public async Task Patch_without_cas_is_refused_when_the_secret_requires_cas()
    {
        // PATCH must not bypass cas_required by using the version it has just read.
        const string Path = "/v1/secret/data/casreq";
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, Path, adminToken, "{\"data\":{\"a\":\"1\"}}")).Status);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Post, "/v1/secret/metadata/casreq", adminToken, "{\"cas_required\":true}")).Status);

        (HttpStatusCode refused, JsonElement error) = await SendAsync(HttpMethod.Patch, Path, adminToken, "{\"data\":{\"a\":\"2\"}}", contentType: "application/merge-patch+json");
        Assert.Equal(HttpStatusCode.BadRequest, refused);
        Assert.Equal("check-and-set parameter required for this call", error.GetProperty("errors")[0].GetString());
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Patch, Path, adminToken, "{\"data\":{\"a\":\"2\"},\"options\":{\"cas\":1}}", contentType: "application/merge-patch+json")).Status);

        // Without cas_required, a token that may read and write (but not read metadata) can still patch without cas.
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/secret/data/plainpatch", pgToken, "{\"data\":{\"a\":\"1\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Patch, "/v1/secret/data/plainpatch", pgToken, "{\"data\":{\"a\":\"2\"}}", contentType: "application/merge-patch+json")).Status);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("undelete")]
    public async Task An_empty_version_list_is_refused(string area)
    {
        // An empty list used to act on the latest version.
        await SendAsync(HttpMethod.Post, "/v1/secret/data/emptyv", adminToken, "{\"data\":{\"a\":\"1\"}}");
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Post, $"/v1/secret/{area}/emptyv", adminToken, "{\"versions\":[]}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/secret/data/emptyv", adminToken)).Status);
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> SendAsync(
        HttpMethod method, string path, string? token, string? body = null, string? vaultNamespace = null, string contentType = "application/json", (string Name, string Value)? header = null)
    {
        using HttpRequestMessage request = new(method, path);
        if (header is { } h)
        {
            request.Headers.Add(h.Name, h.Value);
        }

        if (token is not null)
        {
            request.Headers.Add("X-Vault-Token", token);
        }

        if (vaultNamespace is not null)
        {
            request.Headers.Add("X-Vault-Namespace", vaultNamespace);
        }

        // pg_tde sends Content-Type: application/json on every request, including GETs.
        request.Content = new StringContent(body ?? string.Empty, Encoding.UTF8);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
        using HttpResponseMessage response = await http.SendAsync(request, Ct);
        string text = await response.Content.ReadAsStringAsync(Ct);
        JsonElement json = text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone();
        return (response.StatusCode, json);
    }
}
