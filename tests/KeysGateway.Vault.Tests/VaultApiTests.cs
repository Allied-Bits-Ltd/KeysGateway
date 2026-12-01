using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;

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
    private readonly string pgToken = VaultTokens.Create();
    private readonly string adminToken = VaultTokens.Create();
    private readonly string scopedToken = VaultTokens.Create();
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

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, NullLogger<KvService>.Instance));
        builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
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

    [Fact]
    public async Task An_oversized_body_is_413()
    {
        string body = "{\"data\":{\"a\":\"" + new string('x', 1_100_000) + "\"}}";
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await SendAsync(HttpMethod.Post, "/v1/secret/data/big", adminToken, body)).Status);
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> SendAsync(
        HttpMethod method, string path, string? token, string? body = null, string? vaultNamespace = null, string contentType = "application/json")
    {
        using HttpRequestMessage request = new(method, path);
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
