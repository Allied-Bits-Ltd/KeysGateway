// Vault interoperability check with VaultSharp (a test tool, never a gateway dependency).
//
// The KV v2 scenario of interop/vault-clients/hvac_interop.py, or with --scenario transit the Transit scenario of
// interop/vault-clients/transit_hvac_interop.py (TransitScenario.cs). Tokens come from KG_VAULT_TOKEN /
// KG_VAULT_SCOPED_TOKEN (the Transit scenario needs only the first); nothing secret is printed. With --cacert, the
// server certificate must chain to that CA and match the host name.
//
// Output: one JSON object per line per step, then a summary line.

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

using VaultSharp;
using VaultSharp.Core;
using VaultSharp.V1.AuthMethods.Token;
using VaultSharp.V1.Commons;
using VaultSharp.V1.SecretsEngines.KeyValue.V2;

string? addr = null, caCert = null, target = null;
string prefix = "vaultsharp";
string scenario = "kv";
for (int i = 0; i < args.Length - 1; i += 2)
{
    switch (args[i])
    {
        case "--addr": addr = args[i + 1]; break;
        case "--cacert": caCert = args[i + 1]; break;
        case "--target": target = args[i + 1]; break;
        case "--prefix": prefix = args[i + 1]; break;
        case "--scenario": scenario = args[i + 1]; break;
        default: Console.Error.WriteLine("unknown option " + args[i]); return 2;
    }
}

if (addr is null || target is not ("gateway" or "openbao" or "vault") || scenario is not ("kv" or "transit"))
{
    Console.Error.WriteLine("usage: VaultSharpInterop --addr <url> --target gateway|openbao|vault [--cacert <pem>] [--prefix <p>] [--scenario kv|transit]");
    return 2;
}

X509Certificate2? ca = caCert is null ? null : X509CertificateLoader.LoadCertificateFromFile(caCert);
IVaultClient Client(string token) => new VaultClient(new VaultClientSettings(addr, new TokenAuthMethodInfo(token))
{
    PostProcessHttpClientHandlerAction = handler =>
    {
        if (ca is not null && handler is HttpClientHandler h)
        {
            h.ServerCertificateCustomValidationCallback = (_, cert, _, errors) => ValidateWithCa(cert, errors, ca);
        }
    },
});

IVaultClient client = Client(Environment.GetEnvironmentVariable("KG_VAULT_TOKEN") ?? throw new InvalidOperationException("KG_VAULT_TOKEN"));
JsonSerializerOptions json = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
if (scenario == "transit")
{
    return Report(await TransitScenario.RunAsync(client, prefix));
}

IVaultClient scoped = Client(Environment.GetEnvironmentVariable("KG_VAULT_SCOPED_TOKEN") ?? throw new InvalidOperationException("KG_VAULT_SCOPED_TOKEN"));
IKeyValueSecretsEngineV2 kv = client.V1.Secrets.KeyValue.V2;
const string Mount = "secret";
string path = prefix + "/app";
List<Dictionary<string, object>> results = [];

await Step("health", async () =>
{
    var h = await client.V1.System.GetHealthStatusAsync();
    Expect(h.Initialized && !h.Sealed, "not initialized/unsealed");
    return "initialized, unsealed";
});

await Step("seal_status", async () =>
{
    var s = await client.V1.System.GetSealStatusAsync();
    Expect(s.Initialized && !s.Sealed, "not initialized/unsealed");
    return "unsealed";
});

await Step("lookup_self", async () =>
{
    var self = await client.V1.Auth.Token.LookupSelfAsync();
    Expect(self.Data.Policies is not null, "no policies");
    return "authenticated";
});

await Step("mount_info", async () =>
{
    var backend = await client.V1.System.GetSecretBackendAsync(Mount);
    Expect(backend.Data.Type.Type == "kv", "type " + backend.Data.Type.Type);
    Expect(backend.Data.Options["version"]?.ToString() == "2", "kv version");
    return "kv v2";
});

await Step("create_cas0", async () =>
{
    var w = await kv.WriteSecretAsync(path, new Dictionary<string, object> { ["a"] = "1" }, checkAndSet: 0, mountPoint: Mount);
    Expect(w.Data.Version == 1, "version");
    return "version 1";
});

await Step("read", async () =>
{
    var r = await kv.ReadSecretAsync(path, mountPoint: Mount);
    Expect(Value(r.Data.Data, "a") == "1" && r.Data.Data.Count == 1 && r.Data.Metadata.Version == 1, "value/version");
    return "value matches";
});

await Step("cas_conflict_refused", async () =>
{
    await ExpectStatus(HttpStatusCode.BadRequest, () => kv.WriteSecretAsync(path, new Dictionary<string, object> { ["a"] = "x" }, checkAndSet: 0, mountPoint: Mount));
    return "400";
});

await Step("update_cas1", async () =>
{
    var w = await kv.WriteSecretAsync(path, new Dictionary<string, object> { ["a"] = "2", ["b"] = "keep" }, checkAndSet: 1, mountPoint: Mount);
    Expect(w.Data.Version == 2, "version");
    return "version 2";
});

await Step("read_version_1", async () =>
{
    var r = await kv.ReadSecretAsync(path, version: 1, mountPoint: Mount);
    Expect(Value(r.Data.Data, "a") == "1" && r.Data.Data.Count == 1, "old version differs");
    return "version 1 intact";
});

await Step("patch", async () =>
{
    // VaultSharp sends HTTP PATCH with application/merge-patch+json.
    await kv.PatchSecretAsync(path, new PatchSecretDataRequest { Data = new Dictionary<string, object> { ["a"] = "3" } }, Mount);
    var r = await kv.ReadSecretAsync(path, mountPoint: Mount);
    Expect(Value(r.Data.Data, "a") == "3" && Value(r.Data.Data, "b") == "keep" && r.Data.Metadata.Version == 3, "patched value/version");
    return "version 3, merged (HTTP PATCH)";
});

await Step("list", async () =>
{
    var l = await kv.ReadSecretPathsAsync(prefix, Mount);
    Expect(l.Data.Keys.Contains("app"), "not listed");
    return "listed";
});

await Step("metadata", async () =>
{
    var m = await kv.ReadSecretMetadataAsync(path, Mount);
    Expect(m.Data.CurrentVersion == 3 && m.Data.Versions.Count == 3, "metadata");
    return "3 versions";
});

await Step("soft_delete_latest", async () =>
{
    await kv.DeleteSecretAsync(path, Mount);
    await ExpectDeleted(() => kv.ReadSecretAsync(path, mountPoint: Mount));
    return "deleted";
});

await Step("undelete", async () =>
{
    await kv.UndeleteSecretVersionsAsync(path, [3], Mount);
    var r = await kv.ReadSecretAsync(path, mountPoint: Mount);
    Expect(Value(r.Data.Data, "a") == "3", "value after undelete");
    return "restored";
});

await Step("delete_versions", async () =>
{
    await kv.DeleteSecretVersionsAsync(path, [1], Mount);
    await ExpectDeleted(() => kv.ReadSecretAsync(path, version: 1, mountPoint: Mount));
    return "version 1 deleted";
});

await Step("destroy_versions", async () =>
{
    await kv.DestroySecretVersionsAsync(path, [2], Mount);
    var m = await kv.ReadSecretMetadataAsync(path, Mount);
    Expect(m.Data.Versions["2"].Destroyed, "not destroyed");
    return "version 2 destroyed";
});

await Step("config", async () =>
{
    var c = await kv.ReadConfigAsync(Mount);
    Expect(!c.Data.CASRequired, "cas_required");
    return "cas_required false";
});

await Step("delete_metadata", async () =>
{
    await kv.DeleteMetadataAsync(path, Mount);
    await ExpectStatus(HttpStatusCode.NotFound, () => kv.ReadSecretMetadataAsync(path, Mount));
    return "gone";
});

await Step("scoped_token_denied", async () =>
{
    await ExpectStatus(HttpStatusCode.Forbidden, () => scoped.V1.Secrets.KeyValue.V2.ReadSecretAsync(path, mountPoint: Mount));
    return "403";
});

await Step("bad_token_denied", async () =>
{
    await ExpectStatus(HttpStatusCode.Forbidden, () => Client("hvs.invalid-token-for-interop").V1.Auth.Token.LookupSelfAsync());
    return "403";
});

await Step("write_once_mount", async () =>
{
    string once = prefix + "-principal";
    await kv.WriteSecretAsync(once, new Dictionary<string, object> { ["key"] = "QUJD" }, mountPoint: "tde");
    await ExpectStatus(HttpStatusCode.BadRequest, () => kv.WriteSecretAsync(once, new Dictionary<string, object> { ["key"] = "REVG" }, mountPoint: "tde"));
    var r = await kv.ReadSecretAsync(once, mountPoint: "tde");
    Expect(Value(r.Data.Data, "key") == "QUJD", "value changed");
    return "second write refused";
}, gatewayOnly: true);

return Report(results);

int Report(List<Dictionary<string, object>> stepResults)
{
    foreach (Dictionary<string, object> r in stepResults)
    {
        Console.WriteLine(JsonSerializer.Serialize(r, json));
    }

    var executed = stepResults.Where(r => !r.ContainsKey("skipped")).ToList();
    bool passed = executed.All(r => (bool)r["passed"]);
    string version = typeof(VaultClient).Assembly.GetName().Version?.ToString() ?? "?";
    Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["summary"] = true,
        ["client"] = "VaultSharp " + version,
        ["target"] = target,
        ["passed"] = passed,
        ["steps"] = executed.Count,
        ["skipped"] = stepResults.Count - executed.Count,
    }, json));
    return passed ? 0 : 1;
}

async Task Step(string name, Func<Task<string>> body, bool gatewayOnly = false)
{
    if (gatewayOnly && target != "gateway")
    {
        results.Add(new() { ["step"] = name, ["skipped"] = true, ["detail"] = "gateway-only step" });
        return;
    }

    try
    {
        results.Add(new() { ["step"] = name, ["passed"] = true, ["detail"] = await body() });
    }
    catch (Exception ex)
    {
        results.Add(new() { ["step"] = name, ["passed"] = false, ["detail"] = Describe(ex) });
    }
}

static void Expect(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException("expectation failed: " + message);
    }
}

static async Task ExpectStatus(HttpStatusCode status, Func<Task> call)
{
    try
    {
        await call();
    }
    catch (VaultApiException ex) when (ex.HttpStatusCode == status)
    {
        return;
    }

    throw new InvalidOperationException($"expected HTTP {(int)status}");
}

// Vault answers a deleted version with 404 and a body (data null, deletion_time set). Accept either VaultSharp
// surfacing the 404, or returning the body with no data.
static async Task ExpectDeleted(Func<Task<Secret<SecretData>>> read)
{
    try
    {
        var r = await read();
        Expect(r.Data.Data is null && !string.IsNullOrEmpty(r.Data.Metadata.DeletionTime), "deleted version still readable");
    }
    catch (VaultApiException ex) when (ex.HttpStatusCode == HttpStatusCode.NotFound)
    {
    }
}

static string? Value(IDictionary<string, object> data, string key)
    => data.TryGetValue(key, out object? v) ? v?.ToString() : null;

static string Describe(Exception ex)
{
    string text = ex is VaultApiException api
        ? $"VaultApiException {(int)api.HttpStatusCode}: {string.Join("; ", api.ApiErrors ?? [])}"
        : ex.GetType().Name + ": " + ex.Message;
    text = text.ReplaceLineEndings(" ");
    return text.Length > 300 ? text[..300] : text;
}

// Chain to the given CA (custom trust store, no system roots) and require the host name to match.
static bool ValidateWithCa(X509Certificate2? cert, SslPolicyErrors errors, X509Certificate2 ca)
{
    if (cert is null || (errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
    {
        return false;
    }

    using X509Chain chain = new();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(ca);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    return chain.Build(cert);
}
