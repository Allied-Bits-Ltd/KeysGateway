using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Vault.Tests;

/// <summary>
/// The Transit engine over a real loopback Kestrel server: every endpoint, the client lenience Vault shows, Vault's
/// errors, the permissions, the audit classes and the logging.
/// </summary>
public sealed class TransitApiTests : IAsyncLifetime
{
    private const GatewayPermissions FullPermissions =
        GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy;

    private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 7))];
    private static readonly byte[] Secret = Encoding.UTF8.GetBytes("transit-plaintext-s3cr3t-value");
    private static readonly string SecretBase64 = Convert.ToBase64String(Secret);
    private static readonly HttpMethod List = new("LIST");

    private readonly Dictionary<string, string> tokens = new(StringComparer.Ordinal);
    private readonly DevelopmentKeyProtector protector = new();
    private readonly CollectingLoggerFactory logs = new();
    private readonly OutageMaterialStore material = new(new InMemoryMaterialStore());
    private WebApplication app = null!;
    private HttpClient http = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string Full => tokens["full"];

    public async ValueTask InitializeAsync()
    {
        NamespaceId ns = NamespaceId.Parse("pg-a");
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), material, protector, new NamespaceOptions { AllowDestroy = true })]);
        VaultApiOptions options = new() { TokenPepper = Pepper };
        options.Mounts.Add(new KvMount("secret", ns, KvWritePolicy.Versioned));
        options.TransitMounts.Add(new TransitMount("transit", ns));
        AddToken(options, ns, "full", FullPermissions);
        AddToken(options, ns, "client", GatewayPermissions.TransitClient);
        AddToken(options, ns, "encrypt", GatewayPermissions.Encrypt);
        AddToken(options, ns, "decrypt", GatewayPermissions.Decrypt);
        AddToken(options, ns, "read", GatewayPermissions.ReadMetadata);
        AddToken(options, ns, "database", GatewayPermissions.DatabaseClient);
        AddToken(options, ns, "kv-only", FullPermissions, "secret");
        AddToken(options, ns, "no-mounts", FullPermissions | GatewayPermissions.DatabaseClient, string.Empty);
        AddToken(options, ns, "create", GatewayPermissions.Create);

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, logs.CreateLogger<KvService>()));
        builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, logs.CreateLogger<TransitService>()));
        builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, logs.CreateLogger<TransitRequestHandler>()));
        builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
        builder.Services.AddSingleton(new RequestAudit(logs));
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
    public async Task CreateKey_PostAndPut_AnswerKeyInfoAndRepeatChangesNothing()
    {
        Response post = await SendAsync(HttpMethod.Post, "/v1/transit/keys/a", Full, "{}");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/a/rotate", Full);
        Response put = await SendAsync(HttpMethod.Put, "/v1/transit/keys/b", Full, "{\"type\":\"aes256-gcm96\"}");
        Response again = await SendAsync(HttpMethod.Post, "/v1/transit/keys/a", Full, "{}");

        // As Vault: 200 with the key's information, also for a key that exists.
        foreach (Response response in (Response[])[post, put, again])
        {
            Assert.Equal(HttpStatusCode.OK, response.Status);
            Assert.Equal("transit", response.Json.GetProperty("mount_type").GetString());
            Assert.Equal("aes256-gcm96", response.Json.GetProperty("data").GetProperty("type").GetString());
        }

        Assert.Equal(("a", 1), (post.Json.GetProperty("data").GetProperty("name").GetString(), post.Json.GetProperty("data").GetProperty("latest_version").GetInt32()));
        Assert.Equal(("a", 2), (again.Json.GetProperty("data").GetProperty("name").GetString(), again.Json.GetProperty("data").GetProperty("latest_version").GetInt32()));
        Assert.Equal(2, (await ReadKeyAsync("a")).GetProperty("latest_version").GetInt32());
    }

    [Fact]
    public async Task CreateKey_NeedsOnlyCreate()
    {
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/keys/c", tokens["create"], "{}");

        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.Equal(1, response.Json.GetProperty("data").GetProperty("latest_version").GetInt32());
    }

    [Fact]
    public async Task ReadKey_ListsVersionsFromTheMinimumDecryptionVersion()
    {
        await CreateAsync("trim");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/trim/rotate", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/trim/rotate", Full);

        Response config = await SendAsync(HttpMethod.Post, "/v1/transit/keys/trim/config", Full, "{\"min_decryption_version\":2}");

        // As Vault: versions below min_decryption_version are archived and not listed.
        Assert.Equal(["2", "3"], config.Json.GetProperty("data").GetProperty("keys").EnumerateObject().Select(p => p.Name));
        Assert.Equal(["2", "3"], (await ReadKeyAsync("trim")).GetProperty("keys").EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public async Task ReadKey_ReturnsEveryStandardField()
    {
        await CreateAsync("info");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/info/rotate", Full);

        Response response = await SendAsync(HttpMethod.Get, "/v1/transit/keys/info", Full);

        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.Equal("transit", response.Json.GetProperty("mount_type").GetString());
        JsonElement data = response.Json.GetProperty("data");
        Assert.Equal("info", data.GetProperty("name").GetString());
        Assert.Equal("aes256-gcm96", data.GetProperty("type").GetString());
        JsonElement keys = data.GetProperty("keys");
        Assert.Equal(["1", "2"], keys.EnumerateObject().Select(p => p.Name));
        Assert.All(keys.EnumerateObject(), p => Assert.True(p.Value.GetInt64() > 1_600_000_000));
        Assert.Equal(2, data.GetProperty("latest_version").GetInt32());
        Assert.Equal(0, data.GetProperty("min_available_version").GetInt32());
        Assert.Equal(1, data.GetProperty("min_decryption_version").GetInt32());
        Assert.Equal(0, data.GetProperty("min_encryption_version").GetInt32());
        Assert.Equal(0, data.GetProperty("auto_rotate_period").GetInt64());
        foreach (string name in (string[])["deletion_allowed", "derived", "exportable", "allow_plaintext_backup", "supports_signing", "imported_key"])
        {
            Assert.Equal(JsonValueKind.False, data.GetProperty(name).ValueKind);
        }

        foreach (string name in (string[])["supports_encryption", "supports_decryption", "supports_derivation"])
        {
            Assert.Equal(JsonValueKind.True, data.GetProperty(name).ValueKind);
        }

        Assert.False(data.TryGetProperty("kdf", out _));
    }

    [Fact]
    public async Task ReadKey_Missing_Is404WithEmptyErrors()
    {
        Response response = await SendAsync(HttpMethod.Get, "/v1/transit/keys/none", Full);

        Assert.Equal(HttpStatusCode.NotFound, response.Status);
        Assert.Equal(0, response.Json.GetProperty("errors").GetArrayLength());
    }

    [Fact]
    public async Task ListKeys_ByListAndByGetQuery()
    {
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(List, "/v1/transit/keys", Full)).Status);
        await CreateAsync("b");
        await CreateAsync("a");

        Response listed = await SendAsync(List, "/v1/transit/keys", Full);
        Response queried = await SendAsync(HttpMethod.Get, "/v1/transit/keys?list=true", Full);
        Response slash = await SendAsync(List, "/v1/transit/keys/", Full);

        foreach (Response response in (Response[])[listed, queried, slash])
        {
            Assert.Equal(HttpStatusCode.OK, response.Status);
            Assert.Equal(["a", "b"], response.Json.GetProperty("data").GetProperty("keys").EnumerateArray().Select(e => e.GetString()));
        }
    }

    [Fact]
    public async Task DeleteKey_Answers204AndTheKeyIsGone()
    {
        await CreateAsync("old");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/old/config", Full, "{\"deletion_allowed\":true}");

        Response deleted = await SendAsync(HttpMethod.Delete, "/v1/transit/keys/old", Full);

        Assert.Equal(HttpStatusCode.NoContent, deleted.Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/old", Full)).Status);
    }

    [Fact]
    public async Task ConfigKey_AnswersKeyInfo()
    {
        await CreateAsync("cfg");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/cfg/rotate", Full);

        Response response = await SendAsync(HttpMethod.Put, "/v1/transit/keys/cfg/config", Full, "{\"min_decryption_version\":2,\"deletion_allowed\":true}");

        Assert.Equal(HttpStatusCode.OK, response.Status);
        JsonElement data = response.Json.GetProperty("data");
        Assert.Equal(2, data.GetProperty("min_decryption_version").GetInt32());
        Assert.True(data.GetProperty("deletion_allowed").GetBoolean());
        Assert.Equal("cfg", data.GetProperty("name").GetString());
    }

    [Fact]
    public async Task RotateKey_PostAndPut_AnswerKeyInfo()
    {
        await CreateAsync("rot");

        Response post = await SendAsync(HttpMethod.Post, "/v1/transit/keys/rot/rotate", Full);
        Response put = await SendAsync(HttpMethod.Put, "/v1/transit/keys/rot/rotate", Full);

        Assert.Equal(HttpStatusCode.OK, post.Status);
        Assert.Equal(2, post.Json.GetProperty("data").GetProperty("latest_version").GetInt32());
        Assert.Equal(3, put.Json.GetProperty("data").GetProperty("latest_version").GetInt32());
    }

    [Fact]
    public async Task EncryptDecrypt_RoundTrip()
    {
        await CreateAsync("k");

        Response encrypted = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}");
        string ciphertext = encrypted.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        Response decrypted = await SendAsync(HttpMethod.Put, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");

        Assert.Equal(HttpStatusCode.OK, encrypted.Status);
        Assert.StartsWith("vault:v1:", ciphertext, StringComparison.Ordinal);
        Assert.Equal(1, encrypted.Json.GetProperty("data").GetProperty("key_version").GetInt32());
        Assert.Equal(HttpStatusCode.OK, decrypted.Status);
        Assert.Equal(SecretBase64, decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task Encrypt_EmptyPlaintext_RoundTrips()
    {
        await CreateAsync("k");

        string ciphertext = await EncryptAsync("k", string.Empty);
        Response decrypted = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");

        Assert.Equal(HttpStatusCode.OK, decrypted.Status);
        Assert.Equal(string.Empty, decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task Encrypt_MissingKey_CreatedOnlyWithCreatePermission()
    {
        Response withoutCreate = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/auto", tokens["client"], $"{{\"plaintext\":\"{SecretBase64}\"}}");
        Response batchWithoutCreate = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/auto", tokens["client"], $"{{\"batch_input\":[{{\"plaintext\":\"{SecretBase64}\"}}]}}");
        Response withCreate = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/auto", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"type\":\"aes256-gcm96\"}}");

        // As Vault: encrypting to a missing key is a create, which the token may not do.
        Assert.Equal(HttpStatusCode.Forbidden, withoutCreate.Status);
        Assert.Equal("permission denied", Error(withoutCreate));
        Assert.Equal(HttpStatusCode.Forbidden, batchWithoutCreate.Status);
        Assert.Equal("permission denied", Error(batchWithoutCreate));
        Assert.Equal(HttpStatusCode.OK, withCreate.Status);
        Assert.Equal(1, (await ReadKeyAsync("auto")).GetProperty("latest_version").GetInt32());
    }

    [Fact]
    public async Task Encrypt_AutoCreateWithContext_RefusedAsDerived()
    {
        // Vault creates a derived key when an upsert carries a context; the gateway has no derived keys.
        string context = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"bucket\":\"b\"}"));

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/derived", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"context\":\"{context}\"}}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Contains("derived", Error(response), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/derived", Full)).Status);
    }

    [Fact]
    public async Task Rewrap_ToTheLatestVersion()
    {
        await CreateAsync("k");
        string v1 = await EncryptAsync("k", SecretBase64);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);

        Response rewrapped = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{v1}\"}}");
        string v2 = rewrapped.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        Response decrypted = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{v2}\"}}");

        Assert.Equal(HttpStatusCode.OK, rewrapped.Status);
        Assert.StartsWith("vault:v2:", v2, StringComparison.Ordinal);
        Assert.Equal(2, rewrapped.Json.GetProperty("data").GetProperty("key_version").GetInt32());
        Assert.Equal(SecretBase64, decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task DataKey_PlaintextAndWrapped()
    {
        await CreateAsync("dk");

        Response plain = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/dk", Full, "{}");
        Response wrapped = await SendAsync(HttpMethod.Put, "/v1/transit/datakey/wrapped/dk", Full, "{\"bits\":512}");
        Response small = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/dk", Full, "{\"bits\":\"128\"}");

        Assert.Equal(HttpStatusCode.OK, plain.Status);
        JsonElement data = plain.Json.GetProperty("data");
        string dataKey = data.GetProperty("plaintext").GetString()!;
        Assert.Equal(32, Convert.FromBase64String(dataKey).Length);
        Assert.Equal(1, data.GetProperty("key_version").GetInt32());
        Response opened = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/dk", Full, $"{{\"ciphertext\":\"{data.GetProperty("ciphertext").GetString()}\"}}");
        Assert.Equal(dataKey, opened.Json.GetProperty("data").GetProperty("plaintext").GetString());

        Assert.Equal(HttpStatusCode.OK, wrapped.Status);
        Assert.False(wrapped.Json.GetProperty("data").TryGetProperty("plaintext", out _));
        Response openedWrapped = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/dk", Full, $"{{\"ciphertext\":\"{wrapped.Json.GetProperty("data").GetProperty("ciphertext").GetString()}\"}}");
        Assert.Equal(64, Convert.FromBase64String(openedWrapped.Json.GetProperty("data").GetProperty("plaintext").GetString()!).Length);
        Assert.Equal(16, Convert.FromBase64String(small.Json.GetProperty("data").GetProperty("plaintext").GetString()!).Length);
    }

    [Fact]
    public async Task Batch_EncryptAndDecrypt_KeepOrderAndEchoReferences()
    {
        await CreateAsync("k");
        string[] plaintexts = [.. Enumerable.Range(0, 3).Select(i => Convert.ToBase64String(Encoding.UTF8.GetBytes("item-" + i)))];
        string encryptBody = "{\"batch_input\":[" + string.Join(",", plaintexts.Select((p, i) => $"{{\"plaintext\":\"{p}\",\"reference\":\"r{i}\"}}")) + "]}";

        Response encrypted = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, encryptBody);
        JsonElement[] results = [.. encrypted.Json.GetProperty("data").GetProperty("batch_results").EnumerateArray()];
        string decryptBody = "{\"batch_input\":[" + string.Join(",", results.Select(r => $"{{\"ciphertext\":\"{r.GetProperty("ciphertext").GetString()}\",\"reference\":\"{r.GetProperty("reference").GetString()}\"}}")) + "]}";
        Response decrypted = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, decryptBody);

        Assert.Equal(HttpStatusCode.OK, encrypted.Status);
        Assert.Equal(["r0", "r1", "r2"], results.Select(r => r.GetProperty("reference").GetString()));
        Assert.All(results, r => Assert.Equal(1, r.GetProperty("key_version").GetInt32()));
        Assert.All(results, r => Assert.False(r.TryGetProperty("error", out _)));
        Assert.Equal(HttpStatusCode.OK, decrypted.Status);
        JsonElement[] opened = [.. decrypted.Json.GetProperty("data").GetProperty("batch_results").EnumerateArray()];
        Assert.Equal(plaintexts, opened.Select(r => r.GetProperty("plaintext").GetString()));
        Assert.Equal(["r0", "r1", "r2"], opened.Select(r => r.GetProperty("reference").GetString()));
    }

    [Fact]
    public async Task Batch_WithAFailedItem_Is400WithResults_UnlessPartialFailureCodeIsGiven()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);
        string mixed = $"{{\"batch_input\":[{{\"ciphertext\":\"{good}\"}},{{\"ciphertext\":\"garbage\",\"reference\":\"bad\"}}]";

        Response plain = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, mixed + "}");
        Response overridden = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, mixed + ",\"partial_failure_response_code\":207}");
        Response allFailed = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, "{\"batch_input\":[{\"ciphertext\":\"garbage\"}],\"partial_failure_response_code\":207}");

        Assert.Equal(HttpStatusCode.BadRequest, plain.Status);
        JsonElement[] results = [.. plain.Json.GetProperty("data").GetProperty("batch_results").EnumerateArray()];
        Assert.Equal(SecretBase64, results[0].GetProperty("plaintext").GetString());
        Assert.Equal("invalid ciphertext: no prefix", results[1].GetProperty("error").GetString());
        Assert.Equal("bad", results[1].GetProperty("reference").GetString());
        Assert.Equal((HttpStatusCode)207, overridden.Status);
        Assert.Equal(HttpStatusCode.BadRequest, allFailed.Status);
        Assert.Single(allFailed.Json.GetProperty("data").GetProperty("batch_results").EnumerateArray());
    }

    [Fact]
    public async Task Batch_AssociatedDataInAnItem_IsRefusedAndNothingIsEncrypted()
    {
        await CreateAsync("k");

        Response response = await SendAsync(
            HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"batch_input\":[{{\"plaintext\":\"{SecretBase64}\",\"associated_data\":\"YWFk\"}}]}}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.DoesNotContain("vault:v1:", response.Text, StringComparison.Ordinal);
        Assert.Contains(logs.Entries, e => e.EventId == 4203 && e.Message.Contains("associated_data", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(429, 429)]
    [InlineData(403, 403)]
    [InlineData(150, 400)]
    [InlineData(600, 400)]
    [InlineData(204, 400)] // these three cannot carry the batch results
    [InlineData(205, 400)]
    [InlineData(304, 400)]
    public async Task Batch_PartialFailureCode_IsTheStatusButNotTheAuditOutcome(int requested, int answered)
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);
        string body = $"{{\"batch_input\":[{{\"ciphertext\":\"{good}\"}},{{\"ciphertext\":\"garbage\"}}],\"partial_failure_response_code\":{requested}}}";

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, body);
        Response allFailed = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"batch_input\":[{{\"ciphertext\":\"garbage\"}}],\"partial_failure_response_code\":{requested}}}");

        Assert.Equal((HttpStatusCode)answered, response.Status);
        Assert.Equal(SecretBase64, response.Json.GetProperty("data").GetProperty("batch_results")[0].GetProperty("plaintext").GetString());
        string[] audit = [.. logs.For(RequestAudit.Category).Select(e => e.Message).Where(m => m.Contains("operation=transit-decrypt", StringComparison.Ordinal))];
        Assert.Equal(2, audit.Length);
        Assert.StartsWith($"audit outcome=success detail=\"{answered} items=2 failed=1\" ", audit[0], StringComparison.Ordinal);
        Assert.StartsWith("audit outcome=rejected detail=\"400 items=1 failed=1\" ", audit[1], StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, allFailed.Status);
    }

    [Theory]
    [InlineData("/v1/transit/datakey/plaintext/k", "{}")]
    [InlineData("/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("/v1/transit/decrypt/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    public async Task ResponseWrapping_IsRefusedOnTransitRoutes(string path, string body)
    {
        await CreateAsync("k");
        foreach (string header in (string[])["X-Vault-Wrap-TTL", "X-Vault-Wrap-Format"])
        {
            using HttpRequestMessage request = new(HttpMethod.Post, path);
            request.Headers.Add("X-Vault-Token", Full);
            request.Headers.Add(header, header == "X-Vault-Wrap-TTL" ? "5m" : "jwt");
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            using HttpResponseMessage response = await http.SendAsync(request, Ct);
            string text = await response.Content.ReadAsStringAsync(Ct);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("response wrapping is not supported", text, StringComparison.Ordinal);
            Assert.DoesNotContain("plaintext", text, StringComparison.Ordinal);
            Assert.DoesNotContain("vault:v1:", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Batch_FailedDecryptItem_HasEmptyPlaintext()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"batch_input\":[{{\"ciphertext\":\"{good}\"}},{{\"ciphertext\":\"garbage\"}}]}}");

        // As Vault: a failed decrypt item carries an empty plaintext beside its error.
        JsonElement failed = response.Json.GetProperty("data").GetProperty("batch_results")[1];
        Assert.Equal(["error", "plaintext", "reference"], failed.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(string.Empty, failed.GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task Batch_Rewrap_Answers200WhateverItsItems()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);

        Response partial = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"batch_input\":[{{\"ciphertext\":\"{good}\"}},{{\"ciphertext\":\"garbage\"}}],\"partial_failure_response_code\":207}}");
        Response allFailed = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, "{\"batch_input\":[{\"ciphertext\":\"garbage\"}]}");

        // As Vault: a rewrap batch answers 200; each item carries its own error.
        Assert.Equal(HttpStatusCode.OK, partial.Status);
        Assert.Equal("invalid ciphertext: no prefix", partial.Json.GetProperty("data").GetProperty("batch_results")[1].GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.OK, allFailed.Status);
        Assert.Equal("invalid ciphertext: no prefix", allFailed.Json.GetProperty("data").GetProperty("batch_results")[0].GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("encrypt", "plaintext")]
    [InlineData("decrypt", "ciphertext")]
    [InlineData("rewrap", "ciphertext")]
    public async Task Batch_ContextInSomeItemsOnly_Is400(string endpoint, string field)
    {
        await CreateAsync("k");
        string value = field == "plaintext" ? SecretBase64 : await EncryptAsync("k", SecretBase64);

        Response response = await SendAsync(
            HttpMethod.Post, "/v1/transit/" + endpoint + "/k", Full, $"{{\"batch_input\":[{{\"{field}\":\"{value}\",\"context\":\"\"}},{{\"{field}\":\"{value}\",\"context\":\"Y3R4\"}}]}}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("context should be set either in all the request blocks or in none", Error(response));
        Assert.Contains(logs.Entries, e => e.EventId == 4203 && e.Level == LogLevel.Debug
            && e.Message.Contains("reason context-in-some-items", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Batch_EmptyInput_Is400()
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"batch_input\":[]}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("missing batch input to process", Error(response));
    }

    [Fact]
    public async Task Leniency_PutOnEveryWriteEndpoint()
    {
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/keys/k", Full, "{}")).Status);
        Response encrypted = await SendAsync(HttpMethod.Put, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}");
        string ciphertext = encrypted.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;

        Assert.Equal(HttpStatusCode.OK, encrypted.Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/datakey/wrapped/k", Full, "{}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/keys/k/rotate", Full)).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Put, "/v1/transit/keys/k/config", Full, "{}")).Status);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    public async Task Leniency_AnyContentType_ParsedAsJson(string? contentType)
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}", contentType);

        Assert.Equal(HttpStatusCode.OK, response.Status);
    }

    [Fact]
    public async Task Leniency_NoBodyOnCreateAndRotate()
    {
        Response created = await SendAsync(HttpMethod.Post, "/v1/transit/keys/k", Full);
        Response rotated = await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);

        Assert.Equal(HttpStatusCode.OK, created.Status);
        Assert.Equal(HttpStatusCode.OK, rotated.Status);
    }

    [Fact]
    public async Task Leniency_VaultSharpNullFields()
    {
        await CreateAsync("k");

        Response encrypted = await SendAsync(
            HttpMethod.Post,
            "/v1/transit/encrypt/k",
            Full,
            $"{{\"batch_input\":null,\"plaintext\":\"{SecretBase64}\",\"context\":null,\"key_version\":null,\"nonce\":null,\"type\":\"aes256-gcm96\",\"convergent_encryption\":false,\"partial_failure_response_code\":400}}",
            "text/plain; charset=utf-8");
        string ciphertext = encrypted.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        Response decrypted = await SendAsync(
            HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\",\"context\":null,\"nonce\":null,\"partial_failure_response_code\":400}}");

        Assert.Equal(HttpStatusCode.OK, encrypted.Status);
        Assert.Equal(HttpStatusCode.OK, decrypted.Status);
        Assert.Equal(SecretBase64, decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task Leniency_KeyVersionAsString()
    {
        await CreateAsync("k");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"key_version\":\"1\"}}");

        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.StartsWith("vault:v1:", response.Json.GetProperty("data").GetProperty("ciphertext").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Leniency_EmptyContextAndAssociatedData()
    {
        await CreateAsync("k");

        Response java = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"context\":\"\"}}");
        Response go = await SendAsync(HttpMethod.Put, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"associated_data\":\"\"}}");
        string ciphertext = go.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        Response goDecrypt = await SendAsync(HttpMethod.Put, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\",\"associated_data\":\"\"}}");

        Assert.Equal(HttpStatusCode.OK, java.Status);
        Assert.Equal(HttpStatusCode.OK, go.Status);
        Assert.Equal(SecretBase64, goDecrypt.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task Leniency_ExtraNameField()
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"name\":\"k\",\"plaintext\":\"{SecretBase64}\"}}");

        Assert.Equal(HttpStatusCode.OK, response.Status);
    }

    [Fact]
    public async Task ContextOnNonDerived_Ignored_OverHttp()
    {
        await CreateAsync("ceph");
        string context = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"aws:s3:arn\":\"arn:aws:s3:::bucket/object\"}"));

        Response dataKey = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/ceph", Full, $"{{\"context\":\"{context}\"}}");
        JsonElement data = dataKey.Json.GetProperty("data");
        Response decrypted = await SendAsync(
            HttpMethod.Post, "/v1/transit/decrypt/ceph", Full, $"{{\"context\":\"{context}\",\"ciphertext\":\"{data.GetProperty("ciphertext").GetString()}\"}}");

        Assert.Equal(HttpStatusCode.OK, dataKey.Status);
        Assert.Equal(HttpStatusCode.OK, decrypted.Status);
        Assert.Equal(data.GetProperty("plaintext").GetString(), decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
    }

    [Fact]
    public async Task ResponseContentType_IsExactlyApplicationJson()
    {
        await CreateAsync("k");

        Response ok = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}");
        Response error = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, "{\"ciphertext\":\"garbage\"}");

        Assert.Equal("application/json", ok.ContentType);
        Assert.Equal("application/json", error.ContentType);
    }

    [Theory]
    [InlineData("/v1/transit/keys/u", "{\"derived\":true}", "derived")]
    [InlineData("/v1/transit/keys/u", "{\"type\":\"chacha20-poly1305\"}", "chacha20-poly1305")]
    [InlineData("/v1/transit/keys/u", "{\"exportable\":true}", "exportable")]
    [InlineData("/v1/transit/keys/u", "{\"key_size\":32}", "key_size")]
    [InlineData("/v1/transit/keys/u", "{\"managed_key_name\":\"hsm\"}", "managed_key_name")]
    [InlineData("/v1/transit/keys/u", "{\"auto_rotate_period\":\"24h\"}", "auto_rotate_period")]
    [InlineData("/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\",\"nonce\":\"AAAA\"}", "nonce")]
    [InlineData("/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\",\"associated_data\":\"AAAA\"}", "associated_data")]
    [InlineData("/v1/transit/keys/k/config", "{\"exportable\":true}", "exportable")]
    [InlineData("/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\",\"padding_scheme\":\"oaep\"}", "padding_scheme")]
    [InlineData("/v1/transit/decrypt/k", "{\"batch_input\":[{\"ciphertext\":\"vault:v1:AAAA\",\"padding_scheme\":\"pkcs1v15\"}]}", "padding_scheme")]
    [InlineData("/v1/transit/datakey/plaintext/k", "{\"padding_scheme\":\"oaep\"}", "padding_scheme")]
    [InlineData("/v1/transit/datakey/plaintext/k", "{\"associated_data\":\"AAAA\"}", "associated_data")]
    [InlineData("/v1/transit/datakey/wrapped/k", "{\"associated_data\":\"AAAA\"}", "associated_data")]
    [InlineData("/v1/transit/encrypt/k", "{\"batch_input\":[{\"plaintext\":\"AAAA\",\"associated_data\":\"AAAA\"}]}", "associated_data")]
    [InlineData("/v1/transit/decrypt/k", "{\"batch_input\":[{\"ciphertext\":\"vault:v1:AAAA\"},{\"ciphertext\":\"vault:v1:AAAA\",\"associated_data\":\"AAAA\"}]}", "associated_data")]
    [InlineData("/v1/transit/rewrap/k", "{\"batch_input\":[{\"ciphertext\":\"vault:v1:AAAA\",\"associated_data\":\"AAAA\"}]}", "associated_data")]
    public async Task UnsupportedFields_400(string path, string body, string named)
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, path, Full, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Contains(named, Error(response), StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnsupportedFields_DefaultValuesAreAccepted()
    {
        Response response = await SendAsync(
            HttpMethod.Post,
            "/v1/transit/keys/k",
            Full,
            "{\"type\":\"aes256-gcm96\",\"padding_scheme\":\"\",\"derived\":false,\"convergent_encryption\":false,\"exportable\":\"false\",\"allow_plaintext_backup\":false,\"auto_rotate_period\":\"0s\",\"key_size\":0}");

        Assert.Equal(HttpStatusCode.OK, response.Status);
    }

    [Theory]
    [InlineData("{\"plaintext\":\"AAAA\",\"key_version\":\"one\"}", "key_version")]
    [InlineData("{\"plaintext\":\"AAAA\",\"key_version\":1.5}", "key_version")]
    [InlineData("{\"plaintext\":42}", "plaintext")]
    [InlineData("{\"batch_input\":{\"plaintext\":\"AAAA\"}}", "batch_input")]
    [InlineData("{\"batch_input\":[\"AAAA\"]}", "batch_input")]
    public async Task Errors_InvalidFieldValue_400(string body, string field)
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Contains(field, Error(response), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/v1/transit/decrypt/none", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("/v1/transit/rewrap/none", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("/v1/transit/datakey/plaintext/none", "{}")]
    [InlineData("/v1/transit/keys/none/rotate", "{}", "key not found")]
    [InlineData("/v1/transit/keys/none/config", "{\"deletion_allowed\":true}", "no existing key named none could be found")]
    [InlineData("/v1/transit/keys/none/config", "{\"exportable\":true}", "no existing key named none could be found")]
    public async Task Errors_MissingKey_400(string path, string body, string text = "encryption key not found")
    {
        Response response = await SendAsync(HttpMethod.Post, path, Full, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal(text, Error(response));
    }

    [Fact]
    public async Task Errors_Ciphertext_VaultTexts()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);
        byte[] payload = Convert.FromBase64String(good["vault:v1:".Length..]);
        payload[^1] ^= 0x01;
        string tampered = "vault:v1:" + Convert.ToBase64String(payload);
        string tooNew = "vault:v9:" + good["vault:v1:".Length..];

        Assert.Equal("invalid ciphertext: no prefix", await DecryptErrorAsync("k", "garbage"));
        Assert.Equal("invalid ciphertext: version number could not be decoded", await DecryptErrorAsync("k", "vault:vx:AAAA"));
        Assert.Equal("invalid ciphertext: version is too new", await DecryptErrorAsync("k", tooNew));
        Assert.Equal("cipher: message authentication failed", await DecryptErrorAsync("k", tampered));
        Assert.Equal("invalid ciphertext: could not decode base64", await DecryptErrorAsync("k", "vault:v1:@@@@"));
        Assert.Equal("invalid ciphertext length", await DecryptErrorAsync("k", "vault:v1:AAAA"));
        Assert.Equal("invalid ciphertext: could not decode base64", await DecryptErrorAsync("k", good[..16] + " " + good[16..]));

        // Vault's decoder skips line breaks inside the Base64.
        Response lineBreak = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{good[..16]}\\r\\n{good[16..]}\"}}");
        Assert.Equal(SecretBase64, lineBreak.Json.GetProperty("data").GetProperty("plaintext").GetString());
        Assert.Equal("missing ciphertext to decrypt", Error(await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, "{}")));
    }

    [Fact]
    public async Task Errors_VersionBelowMinDecryption_TooOld()
    {
        await CreateAsync("k");
        string v1 = await EncryptAsync("k", SecretBase64);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"min_decryption_version\":2}");

        Assert.Equal("ciphertext or signature version is disallowed by policy (too old)", await DecryptErrorAsync("k", v1));
        Response rewrap = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{v1}\"}}");
        Assert.Equal("ciphertext or signature version is disallowed by policy (too old)", Error(rewrap));
    }

    [Fact]
    public async Task Errors_PlaintextNotBase64()
    {
        await CreateAsync("k");

        Response single = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"not base64!\"}");
        Response batch = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"batch_input\":[{{\"plaintext\":\"{SecretBase64}\"}},{{\"plaintext\":\"not base64!\"}}]}}");
        Response missing = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{}");

        // Vault passes on its Base64 decoder's error, with the offset of the first bad character.
        Assert.Equal(HttpStatusCode.BadRequest, single.Status);
        Assert.Equal("illegal base64 data at input byte 3", Error(single));
        Assert.Equal(HttpStatusCode.BadRequest, batch.Status);
        JsonElement[] results = [.. batch.Json.GetProperty("data").GetProperty("batch_results").EnumerateArray()];
        Assert.StartsWith("vault:v1:", results[0].GetProperty("ciphertext").GetString(), StringComparison.Ordinal);
        Assert.Equal("illegal base64 data at input byte 3", results[1].GetProperty("error").GetString());
        Assert.Equal("missing plaintext to encrypt", Error(missing));
        Assert.Equal("illegal base64 data at input byte 4", Error(await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"aGVsbG8\"}")));
        Assert.Equal("illegal base64 data at input byte 4", Error(await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"aGVs bG8=\"}")));
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"aGVs\\r\\nbG8=\"}")).Status);
    }

    [Fact]
    public async Task Errors_ContextNotBase64()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);

        Response encrypt = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"context\":\"%%%\"}}");
        Response decrypt = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{good}\",\"context\":\"ab%c\"}}");
        Response rewrap = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{good}\",\"context\":\"%%%\"}}");
        Response dataKey = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/k", Full, "{\"context\":\"%%%\"}");

        Assert.Equal("illegal base64 data at input byte 0", Error(encrypt));
        Assert.Equal("illegal base64 data at input byte 2", Error(decrypt));
        Assert.Equal("illegal base64 data at input byte 0", Error(rewrap));
        Assert.Equal("failed to base64-decode context", Error(dataKey));
    }

    [Fact]
    public async Task Errors_KeySettingsAndConfig_VaultTexts()
    {
        await CreateAsync("k");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);

        Assert.Equal("unknown key type nosuch", Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/u", Full, "{\"type\":\"nosuch\"}")));
        Assert.Equal("convergent encryption requires derivation to be enabled", Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/u", Full, "{\"convergent_encryption\":true}")));
        Assert.Equal("key_size is not valid for algorithm aes256-gcm96", Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/u", Full, "{\"key_size\":32}")));
        Assert.Equal("invalid bit length", Error(await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/k", Full, "{\"bits\":100}")));
        Assert.Equal("invalid bit length", Error(await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/k", Full, "{\"bits\":0}")));
        Assert.Equal(
            "cannot set min decryption version of 9, latest key version is 2",
            Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"min_decryption_version\":9}")));
        Assert.Equal(
            "min encryption version cannot be negative",
            Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"min_encryption_version\":-1}")));
        Assert.Equal(
            "cannot set min encryption/decryption values; min encryption version of 1 must be greater than or equal to min decryption version of 2",
            Error(await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"min_decryption_version\":2,\"min_encryption_version\":1}")));
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/u", Full)).Status);
    }

    [Fact]
    public async Task Errors_EncryptionVersion_VaultTexts()
    {
        await CreateAsync("k");
        string v1 = await EncryptAsync("k", SecretBase64);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"min_encryption_version\":2}");
        const string Negative = "requested version for encryption is negative";
        const string TooHigh = "requested version for encryption is higher than the latest key version";
        const string TooLow = "requested version for encryption is less than the minimum encryption key version";

        foreach ((string body, string expected) in (List<(string, string)>)[($"\"key_version\":-1", Negative), ("\"key_version\":9", TooHigh), ("\"key_version\":1", TooLow)])
        {
            Assert.Equal(expected, Error(await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",{body}}}")));
            Assert.Equal(expected, Error(await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{v1}\",{body}}}")));
            Response dataKey = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/wrapped/k", Full, $"{{{body}}}");
            Assert.Equal(HttpStatusCode.BadRequest, dataKey.Status);
            Assert.Equal(expected, Error(dataKey));
        }
    }

    [Fact]
    public async Task Errors_DeleteWithoutDeletionAllowed()
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Delete, "/v1/transit/keys/k", Full);

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("error deleting policy k: deletion is not allowed for this key", Error(response));
        Assert.Equal("error deleting policy none: could not delete key; not found", Error(await SendAsync(HttpMethod.Delete, "/v1/transit/keys/none", Full)));
    }

    [Theory]
    [InlineData("GET", "/v1/transit/encrypt/k", 405, "unsupported operation")]
    [InlineData("LIST", "/v1/transit/encrypt/k", 404, "unsupported path")]
    [InlineData("LIST", "/v1/transit/keys/k", 404, "unsupported path")]
    [InlineData("LIST", "/v1/transit/keys/k/rotate", 404, "unsupported path")]
    [InlineData("PATCH", "/v1/transit/keys/k", 405, "unsupported operation")]
    [InlineData("GET", "/v1/transit/keys", 405, "unsupported operation")]
    [InlineData("POST", "/v1/transit/keys/k/rotate/extra", 404, "unsupported path")]
    [InlineData("POST", "/v1/transit/keys/k/trim", 404, "unsupported path")]
    [InlineData("GET", "/v1/transit/export/encryption-key/k", 404, "unsupported path")]
    [InlineData("POST", "/v1/transit/datakey/other/k", 400, "Invalid path, must be 'plaintext' or 'wrapped'")]
    [InlineData("POST", "/v1/transit/hmac/k", 404, "unsupported path")]
    [InlineData("POST", "/v1/transit", 404, "unsupported path")]
    public async Task Errors_UnsupportedPathOrMethod(string method, string path, int status, string text)
    {
        await CreateAsync("k");

        Response response = await SendAsync(new HttpMethod(method), path, Full, method is "GET" or "LIST" ? null : "{}");

        Assert.Equal((HttpStatusCode)status, response.Status);
        Assert.Equal(text, Error(response));
        Assert.Contains(logs.Entries, e => e.EventId == 4108 && e.Message.Contains("mount transit", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("client", "POST", "/v1/transit/keys/n", "{}")]
    [InlineData("client", "POST", "/v1/transit/keys/k/rotate", "{}")]
    [InlineData("client", "POST", "/v1/transit/keys/k/config", "{}")]
    [InlineData("client", "DELETE", "/v1/transit/keys/k", null)]
    [InlineData("client", "LIST", "/v1/transit/keys", null)]
    [InlineData("encrypt", "GET", "/v1/transit/keys/k", null)]
    [InlineData("decrypt", "POST", "/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("decrypt", "POST", "/v1/transit/datakey/plaintext/k", "{}")]
    [InlineData("decrypt", "POST", "/v1/transit/rewrap/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("encrypt", "POST", "/v1/transit/rewrap/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("encrypt", "POST", "/v1/transit/decrypt/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("read", "POST", "/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("database", "POST", "/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("database", "POST", "/v1/transit/decrypt/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    [InlineData("kv-only", "GET", "/v1/transit/keys/k", null)]
    [InlineData("kv-only", "POST", "/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("no-mounts", "GET", "/v1/transit/keys/k", null)]
    [InlineData("no-mounts", "LIST", "/v1/transit/keys", null)]
    [InlineData("no-mounts", "POST", "/v1/transit/keys/other", "{}")]
    [InlineData("no-mounts", "POST", "/v1/transit/encrypt/k", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("no-mounts", "POST", "/v1/transit/encrypt/new", "{\"plaintext\":\"AAAA\"}")]
    [InlineData("no-mounts", "POST", "/v1/transit/decrypt/k", "{\"ciphertext\":\"vault:v1:AAAA\"}")]
    public async Task Permissions_403(string token, string method, string path, string? body)
    {
        await CreateAsync("k");

        Response response = await SendAsync(new HttpMethod(method), path, tokens[token], body);

        Assert.Equal(HttpStatusCode.Forbidden, response.Status);
        Assert.Equal("permission denied", Error(response));
    }

    [Fact]
    public async Task Permissions_ATokenWithAnEmptyMountsListReachesTheKvMountsOnly()
    {
        // An empty Mounts list covers the namespace's KV mounts; a Transit mount must be named (see Permissions_403).
        await CreateAsync("k");

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/secret/data/app", tokens["no-mounts"], "{\"data\":{\"a\":\"b\"}}")).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", tokens["no-mounts"], $"{{\"plaintext\":\"{SecretBase64}\"}}")).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/created", tokens["no-mounts"], $"{{\"plaintext\":\"{SecretBase64}\"}}")).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/created", Full)).Status); // nothing was auto-created
    }

    [Fact]
    public async Task Permissions_TheTableAllows()
    {
        await CreateAsync("k");
        string ciphertext = await EncryptAsync("k", SecretBase64);

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", tokens["encrypt"], $"{{\"plaintext\":\"{SecretBase64}\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/datakey/wrapped/k", tokens["encrypt"], "{}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", tokens["decrypt"], $"{{\"ciphertext\":\"{ciphertext}\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", tokens["client"], $"{{\"ciphertext\":\"{ciphertext}\"}}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/k", tokens["read"])).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/k", tokens["database"])).Status);
    }

    [Fact]
    public async Task Audit_TransitClasses()
    {
        await CreateAsync("k");
        string ciphertext = await EncryptAsync("k", SecretBase64);
        await SendAsync(HttpMethod.Get, "/v1/transit/keys/k", Full);
        await SendAsync(List, "/v1/transit/keys", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/config", Full, "{\"deletion_allowed\":true}");
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/k", Full, "{}");
        await SendAsync(HttpMethod.Delete, "/v1/transit/keys/k", Full);
        await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/trim", Full, "{}");

        string[] audit = [.. logs.For(RequestAudit.Category).Select(e => e.Message)];
        (string Operation, string Target)[] expected =
        [
            ("transit-key-create", "transit/keys/k"),
            ("transit-encrypt", "transit/encrypt/k"),
            ("transit-key-read", "transit/keys/k"),
            ("transit-key-list", "transit/keys"),
            ("transit-key-config", "transit/keys/k/config"),
            ("transit-key-rotate", "transit/keys/k/rotate"),
            ("transit-decrypt", "transit/decrypt/k"),
            ("transit-rewrap", "transit/rewrap/k"),
            ("transit-datakey", "transit/datakey/plaintext/k"),
            ("transit-key-delete", "transit/keys/k"),
            ("transit-unknown", "transit/keys/k/trim"),
        ];
        Assert.Equal(expected.Length, audit.Length);
        for (int i = 0; i < expected.Length; i++)
        {
            Assert.EndsWith($" operation={expected[i].Operation} target={expected[i].Target}", audit[i], StringComparison.Ordinal);
            Assert.Contains("principal=full", audit[i], StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Logging_TransitEventsWithoutSecrets()
    {
        await CreateAsync("k");
        string context = Convert.ToBase64String(Encoding.UTF8.GetBytes("context-s3cr3t"));
        Response encrypted = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"context\":\"{context}\"}}");
        string ciphertext = encrypted.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"batch_input\":[{{\"ciphertext\":\"{ciphertext}\"}},{{\"ciphertext\":\"garbage\"}}]}}");
        Response dataKey = await SendAsync(HttpMethod.Post, "/v1/transit/datakey/plaintext/k", Full, "{}");
        string dataKeyPlaintext = dataKey.Json.GetProperty("data").GetProperty("plaintext").GetString()!;
        await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"not base64!\"}");

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        Assert.Contains(entries, e => e.EventId == 4200 && e.Level == LogLevel.Trace && e.Message.Contains("operation transit-encrypt", StringComparison.Ordinal)
            && e.Message.Contains("mount transit", StringComparison.Ordinal) && e.Message.Contains("key k", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4201 && e.Level == LogLevel.Trace && e.Message.Contains("[plaintext, context]", StringComparison.Ordinal)
            && e.Message.Contains($"plaintext {SecretBase64.Length}, ciphertext 0, context {context.Length}", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4201 && e.Message.Contains($"plaintext 0, ciphertext {ciphertext.Length + "garbage".Length}, context 0", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4201 && e.Message.Contains("batch_input 2 items with fields [ciphertext]", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4202 && e.Level == LogLevel.Debug && e.Message.Contains("2 items, 1 failed", StringComparison.Ordinal)
            && e.Message.Contains("answered 400", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4202 && e.Message.Contains("1 items, 0 failed", StringComparison.Ordinal) && e.Message.Contains("answered 200", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 4203 && e.Level == LogLevel.Debug && e.Message.Contains("field plaintext", StringComparison.Ordinal)
            && e.Message.Contains("bad-base64", StringComparison.Ordinal));

        string all = string.Join("\n", entries.Select(e => e.Message));
        string body = ciphertext["vault:v1:".Length..];
        string[] secrets =
        [
            Encoding.UTF8.GetString(Secret), SecretBase64, Convert.ToHexString(Secret), Convert.ToHexStringLower(Secret), body, body[..12], ciphertext,
            context, "context-s3cr3t", dataKeyPlaintext, Convert.ToHexString(Convert.FromBase64String(dataKeyPlaintext)), Full,
        ];
        foreach (string secret in secrets)
        {
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Audit_UnservedMethodIsNotTheEndpointsClass()
    {
        await CreateAsync("k");

        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/k/rotate", Full)).Status);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await SendAsync(HttpMethod.Get, "/v1/transit/keys/k/config", Full)).Status);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await SendAsync(HttpMethod.Get, "/v1/transit/encrypt/k", Full)).Status);

        string[] audit = [.. logs.For(RequestAudit.Category).Skip(1).Select(e => e.Message)];
        Assert.Equal(3, audit.Length);
        Assert.All(audit, m => Assert.Contains("operation=transit-unknown ", m, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Errors_DuplicatedFieldName_400()
    {
        await CreateAsync("k");

        // A documented difference: Vault uses the last value.
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\",\"plaintext\":\"{SecretBase64}\"}}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("invalid value in request body", Error(response));
    }

    [Fact]
    public async Task Errors_BackendUnavailable_503()
    {
        await CreateAsync("k");
        material.Down = true;

        Response encrypt = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}");
        Response create = await SendAsync(HttpMethod.Post, "/v1/transit/keys/other", Full, "{}");
        Response rotate = await SendAsync(HttpMethod.Post, "/v1/transit/keys/k/rotate", Full);

        foreach (Response response in (Response[])[encrypt, create, rotate])
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.Status);
            Assert.Equal("backend temporarily unavailable", Error(response));
        }

        material.Down = false;
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"plaintext\":\"{SecretBase64}\"}}")).Status);
    }

    [Fact]
    public async Task Errors_MalformedOrTamperedCiphertext_400NeverServerError()
    {
        await CreateAsync("k");
        string good = await EncryptAsync("k", SecretBase64);
        string payload = good["vault:v1:".Length..];
        byte[] tag = Convert.FromBase64String(payload);
        tag[^1] ^= 0x80;
        (string Ciphertext, string Text)[] cases =
        [
            ("vault:v0:" + payload, "invalid ciphertext: version number could not be decoded"),
            ("vault:v01:" + payload, "invalid ciphertext: version number could not be decoded"),
            ("vault:v-1:" + payload, "invalid ciphertext: version number could not be decoded"),
            ("vault:v1:" + Convert.ToBase64String(new byte[27]), "cipher: message authentication failed"),
            ("vault:v1:" + Convert.ToBase64String(new byte[5]), "invalid ciphertext length"),
            ("vault:v1:not*base64", "invalid ciphertext: could not decode base64"),
            ("vault:v1:" + Convert.ToBase64String(tag), "cipher: message authentication failed"),
        ];

        foreach ((string ciphertext, string text) in cases)
        {
            Assert.Equal(text, await DecryptErrorAsync("k", ciphertext));
            Response rewrap = await SendAsync(HttpMethod.Post, "/v1/transit/rewrap/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
            Assert.Equal(HttpStatusCode.BadRequest, rewrap.Status);
            Assert.Equal(text, Error(rewrap));
        }

        Assert.DoesNotContain(logs.Entries, e => e.EventId == 4012);
    }

    [Fact]
    public async Task KvMountsAreUnchanged_BesideATransitMount()
    {
        Response written = await SendAsync(HttpMethod.Post, "/v1/secret/data/app", tokens["database"], "{\"data\":{\"a\":\"1\"}}");
        Response read = await SendAsync(HttpMethod.Get, "/v1/secret/data/app", tokens["database"]);

        Assert.Equal(HttpStatusCode.OK, written.Status);
        Assert.Equal("1", read.Json.GetProperty("data").GetProperty("data").GetProperty("a").GetString());
        Assert.Equal("kv", read.Json.GetProperty("mount_type").GetString());
    }

    [Fact]
    public async Task Encrypt_EscapedAndNonAsciiBase64_ReadFromTheJsonText()
    {
        await CreateAsync("k");

        // JSON escapes are read as the characters they stand for; "\n" is a line break, which Vault skips.
        Response escaped = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"\\u0064GVz\\ndA==\",\"context\":\"\\u0059WJj\"}");
        Assert.Equal(HttpStatusCode.OK, escaped.Status);
        string ciphertext = escaped.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
        Response decrypted = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/k", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        Assert.Equal("dGVzdA==", decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());

        // The offset of a character that is not Base64 is its byte offset, written plainly or escaped.
        Assert.Equal("illegal base64 data at input byte 2", Error(await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"aGé=\"}")));
        Assert.Equal("illegal base64 data at input byte 2", Error(await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, "{\"plaintext\":\"aG\\u00e9=\"}")));

        // The Trace body summary counts the characters of the unescaped text.
        Assert.Contains(logs.Entries, e => e.EventId == 4201 && e.Message.Contains("plaintext 9, ciphertext 0, context 4", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Batch_WithoutThePermission_RefusedBeforeAnyItemIsRead()
    {
        await CreateAsync("k");

        // About 1 MiB of tiny items that are each refused (bad Base64): read item by item, each would log an event.
        string items = string.Join(",", Enumerable.Repeat("{\"plaintext\":\"!\"}", 55_000));
        int before = logs.Entries.Count;
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", tokens["decrypt"], "{\"batch_input\":[" + items + "]}");

        Assert.Equal(HttpStatusCode.Forbidden, response.Status);
        Assert.Equal("permission denied", Error(response));
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 4204);
        Assert.Equal(LogLevel.Debug, refused.Level);
        Assert.Contains("by decrypt refused (403)", refused.Message, StringComparison.Ordinal);
        Assert.Contains("permission-missing (missing: Encrypt)", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries.Skip(before), e => e.EventId is 4201 or 4202 or 4203);

        // The service was not called: it would have logged the missing permission itself.
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1522);
    }

    [Theory]
    [InlineData("POST", "/v1/transit/encrypt/k", "decrypt", "Encrypt", 4204)]
    [InlineData("PUT", "/v1/transit/decrypt/k", "encrypt", "Decrypt", 4204)]
    [InlineData("POST", "/v1/transit/rewrap/k", "decrypt", "Encrypt", 4204)]
    [InlineData("POST", "/v1/transit/datakey/plaintext/k", "decrypt", "Encrypt", 4204)]
    [InlineData("POST", "/v1/transit/datakey/wrapped/k", "read", "Encrypt", 4204)]
    [InlineData("POST", "/v1/transit/keys/other", "client", "Create", 4204)]
    [InlineData("POST", "/v1/transit/keys/k/config", "client", "Lifecycle", 4204)]
    [InlineData("POST", "/v1/secret/data/app", "read", "Create", 4207)]
    [InlineData("PATCH", "/v1/secret/data/app", "create", "Read", 4207)]
    [InlineData("POST", "/v1/secret/metadata/app", "read", "ModifyAttributes", 4207)]
    [InlineData("POST", "/v1/secret/delete/app", "read", "Lifecycle", 4207)]
    [InlineData("PUT", "/v1/secret/undelete/app", "read", "Lifecycle", 4207)]
    [InlineData("POST", "/v1/secret/destroy/app", "database", "Destroy", 4207)]
    public async Task A_token_without_the_permission_is_refused_before_its_body_is_read(string method, string path, string token, string missing, int eventId)
    {
        // The body was read (up to 1 MiB) and parsed before the permission was checked. Here it never completes: a
        // handler that read it would wait, and the request would get no answer.
        await CreateAsync("k");
        int audited = logs.For(RequestAudit.Category).Count;
        (int status, string body) = await SendWithUnfinishedBodyAsync(method, path, tokens[token], method == "PATCH" ? "application/merge-patch+json" : "application/json");

        Assert.Equal(403, status);
        Assert.Equal("{\"errors\":[\"permission denied\"]}", body);
        for (int i = 0; i < 200 && logs.For(RequestAudit.Category).Count == audited; i++)
        {
            await Task.Delay(25, Ct); // the audit event follows the answer
        }

        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == eventId);
        Assert.Equal(LogLevel.Debug, refused.Level);
        Assert.Contains("by " + token + " refused (403) before the request body was read: permission-missing (missing: " + missing + ")", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId is 1122 or 1522); // the service was not called

        // The answer and the audit event are those of a 403 from the service, as for a request without a body.
        string audit = logs.For(RequestAudit.Category)[^1].Message;
        audited = logs.For(RequestAudit.Category).Count;
        Response denied = await SendAsync(HttpMethod.Get, "/v1/transit/keys/k", tokens["encrypt"]);
        Assert.Equal(HttpStatusCode.Forbidden, denied.Status);
        Assert.Equal("{\"errors\":[\"permission denied\"]}", denied.Text);
        Assert.Contains(logs.Entries, e => e.EventId == 1522);
        for (int i = 0; i < 200 && logs.For(RequestAudit.Category).Count == audited; i++)
        {
            await Task.Delay(25, Ct);
        }

        string serviceAudit = logs.For(RequestAudit.Category)[^1].Message;
        Assert.StartsWith("audit outcome=denied detail=403 protocol=vault ", audit, StringComparison.Ordinal);
        Assert.StartsWith("audit outcome=denied detail=403 protocol=vault ", serviceAudit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_token_with_the_permission_still_waits_for_its_body()
    {
        // The control for the test above: with the permission, the request is not answered before its body arrives.
        await CreateAsync("k");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => SendWithUnfinishedBodyAsync("POST", "/v1/transit/encrypt/k", tokens["encrypt"], "application/json", TimeSpan.FromSeconds(1)));
    }

    // Sends a request whose body is announced (Content-Length) but never finished, and reads the answer.
    private async Task<(int Status, string Body)> SendWithUnfinishedBodyAsync(string method, string path, string token, string contentType, TimeSpan? wait = null)
    {
        Uri address = http.BaseAddress!;
        using System.Net.Sockets.TcpClient tcp = new();
        await tcp.ConnectAsync(address.Host, address.Port, Ct);
        System.Net.Sockets.NetworkStream stream = tcp.GetStream();
        string head = $"{method} {path} HTTP/1.1\r\nHost: {address.Authority}\r\nX-Vault-Token: {token}\r\nContent-Type: {contentType}\r\nContent-Length: 100000\r\n\r\n{{\"data\":{{\"a\":";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head), Ct);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(wait ?? TimeSpan.FromSeconds(20));
        using StreamReader reader = new(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        string status = await reader.ReadLineAsync(timeout.Token) ?? string.Empty;
        int length = 0;
        bool chunked = false;
        for (string? line = await reader.ReadLineAsync(timeout.Token); !string.IsNullOrEmpty(line); line = await reader.ReadLineAsync(timeout.Token))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                length = int.Parse(line["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }

            chunked |= line.Equals("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase);
        }

        StringBuilder text = new();
        while (true)
        {
            if (chunked)
            {
                length = int.Parse(await reader.ReadLineAsync(timeout.Token) ?? "0", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
            }

            char[] part = new char[length];
            await reader.ReadBlockAsync(part.AsMemory(), timeout.Token);
            text.Append(part);
            if (!chunked || length == 0)
            {
                break;
            }

            _ = await reader.ReadLineAsync(timeout.Token); // the line end after the chunk
        }

        return (int.Parse(status.Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture), text.ToString());
    }

    [Theory]
    [InlineData("encrypt", "plaintext\":\"!")]
    [InlineData("decrypt", "ciphertext\":\"x")]
    [InlineData("rewrap", "ciphertext\":\"x")]
    public async Task Batch_OverTheItemLimit_RefusedBeforeAnyItemIsRead(string endpoint, string item)
    {
        await CreateAsync("k");

        string items = string.Join(",", Enumerable.Repeat("{\"" + item + "\"}", 1001));
        int before = logs.Entries.Count;
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/" + endpoint + "/k", Full, "{\"batch_input\":[" + items + "]}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("Too many batch items: 1001 (at most 1000).", Error(response));
        CollectingLoggerFactory.LogEntry refused = Assert.Single(logs.Entries, e => e.EventId == 4205);
        Assert.Equal(LogLevel.Debug, refused.Level);
        Assert.Contains("batch-too-large (1001 items, at most 1000)", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries.Skip(before), e => e.EventId is 4201 or 4202 or 4203);
    }

    [Theory]
    [InlineData("a", true)]
    [InlineData("_", true)]
    [InlineData("orders-2026.v1_x", true)]
    [InlineData("A9", true)]
    [InlineData("a b", false)]
    [InlineData("a=b", false)]
    [InlineData("a\"b", false)]
    [InlineData("a'b", false)]
    [InlineData("-a", false)]
    [InlineData("a.", false)]
    [InlineData(".a", false)]
    [InlineData("a-", false)]
    [InlineData("ä", false)]
    [InlineData("", false)]
    public void KeyName_AsVaultsNamePattern(string name, bool valid) => Assert.Equal(valid, TransitRequestHandler.IsVaultKeyName(name));

    [Theory]
    [InlineData("a%20b")]
    [InlineData("a=b")]
    [InlineData("a%22b")]
    [InlineData("-a")]
    public async Task CreateKey_NameOutsideVaultsPattern_IsAnUnsupportedPath(string name)
    {
        Response post = await SendAsync(HttpMethod.Post, "/v1/transit/keys/" + name, Full, "{}");
        Response put = await SendAsync(HttpMethod.Put, "/v1/transit/keys/" + name, Full);

        foreach (Response response in (Response[])[post, put])
        {
            Assert.Equal(HttpStatusCode.NotFound, response.Status);
            Assert.Equal("unsupported path", Error(response));
        }

        Assert.Equal(2, logs.Entries.Count(e => e.EventId == 4206 && e.Level == LogLevel.Debug && e.Message.Contains("create-refused", StringComparison.Ordinal)));
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(List, "/v1/transit/keys", Full)).Status);

        // Encrypt does not create such a key either.
        Response encrypt = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/" + name, Full, $"{{\"plaintext\":\"{SecretBase64}\"}}");
        Assert.Equal(HttpStatusCode.BadRequest, encrypt.Status);
        Assert.Equal("encryption key not found", Error(encrypt));
        Assert.Contains(logs.Entries, e => e.EventId == 4206 && e.Message.Contains("no-auto-create", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(List, "/v1/transit/keys", Full)).Status);
    }

    [Fact]
    public async Task ExistingKey_NameOutsideVaultsPattern_CanStillBeUsedAndDeleted()
    {
        // An earlier version created keys with any name the service takes.
        NamespaceId ns = NamespaceId.Parse("pg-a");
        GatewayPrincipal principal = new("full", ns, FullPermissions, "token");
        Assert.True(await app.Services.GetRequiredService<TransitService>().CreateKeyAsync(principal, new TransitMount("transit", ns), "old key=1", new TransitKeySettings(), Ct));
        const string Path = "/v1/transit/keys/old%20key%3D1";

        Assert.Equal("old key=1", (await SendAsync(HttpMethod.Get, Path, Full)).Json.GetProperty("data").GetProperty("name").GetString());
        string ciphertext = await EncryptAsync("old%20key%3D1", SecretBase64);
        Response decrypted = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/old%20key%3D1", Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        Assert.Equal(SecretBase64, decrypted.Json.GetProperty("data").GetProperty("plaintext").GetString());
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, Path + "/rotate", Full)).Status);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, Path + "/config", Full, "{\"deletion_allowed\":true}")).Status);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, Path, Full)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, Path, Full)).Status);
    }

    [Fact]
    public async Task Errors_DuplicatedFieldNameInABatchItem_400()
    {
        await CreateAsync("k");

        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/k", Full, $"{{\"batch_input\":[{{\"plaintext\":\"{SecretBase64}\",\"plaintext\":\"{SecretBase64}\"}}]}}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("invalid value in request body", Error(response));
        Assert.Contains(logs.Entries, e => e.EventId == 4203 && e.Message.Contains("field plaintext, reason duplicate-field", StringComparison.Ordinal));
    }

    private static string Error(Response response) => response.Json.GetProperty("errors")[0].GetString()!;

    private void AddToken(VaultApiOptions options, NamespaceId ns, string name, GatewayPermissions permissions, string? mount = null)
    {
        string token = VaultTokens.Create();
        VaultTokenEntry entry = new() { Name = name, TokenHash = VaultTokens.Hash(Pepper, token), Namespace = ns, Permissions = permissions };
        // Transit mounts are reached only when a token names them; by default a token names both mounts, and an empty
        // mount leaves the token's Mounts list empty (the namespace's KV mounts only).
        string[] named = mount switch
        {
            null => ["secret", "transit"],
            "" => [],
            _ => [mount],
        };
        foreach (string one in named)
        {
            entry.Mounts.Add(one);
        }

        options.Tokens.Add(entry);
        tokens.Add(name, token);
    }

    private async Task CreateAsync(string name)
        => Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Post, "/v1/transit/keys/" + name, Full, "{}")).Status);

    private async Task<JsonElement> ReadKeyAsync(string name) => (await SendAsync(HttpMethod.Get, "/v1/transit/keys/" + name, Full)).Json.GetProperty("data");

    private async Task<string> EncryptAsync(string name, string plaintextBase64)
    {
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/encrypt/" + name, Full, $"{{\"plaintext\":\"{plaintextBase64}\"}}");
        Assert.Equal(HttpStatusCode.OK, response.Status);
        return response.Json.GetProperty("data").GetProperty("ciphertext").GetString()!;
    }

    private async Task<string> DecryptErrorAsync(string name, string ciphertext)
    {
        Response response = await SendAsync(HttpMethod.Post, "/v1/transit/decrypt/" + name, Full, $"{{\"ciphertext\":\"{ciphertext}\"}}");
        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        return Error(response);
    }

    private async Task<Response> SendAsync(HttpMethod method, string path, string? token, string? body = null, string? contentType = "application/json")
    {
        using HttpRequestMessage request = new(method, path);
        if (token is not null)
        {
            request.Headers.Add("X-Vault-Token", token);
        }

        if (body is not null)
        {
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
            if (contentType is not null)
            {
                request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            }
        }

        using HttpResponseMessage response = await http.SendAsync(request, Ct);
        string text = await response.Content.ReadAsStringAsync(Ct);
        JsonElement json = text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone();
        return new Response(response.StatusCode, json, text, response.Content.Headers.ContentType?.ToString());
    }

    private sealed record Response(HttpStatusCode Status, JsonElement Json, string Text, string? ContentType);

    /// <summary>A material store whose backend can be taken down: reads and writes then fail as unavailable.</summary>
    private sealed class OutageMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public bool Down { get; set; }

        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => Down ? throw new StorageUnavailableException("Simulated outage.") : inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => Down ? throw new StorageUnavailableException("Simulated outage.") : inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => inner.ScheduleDeletionAsync(partition, id, mode, cancellationToken);

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken) => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, CancellationToken cancellationToken) => inner.ListAsync(partition, cancellationToken);
    }
}
