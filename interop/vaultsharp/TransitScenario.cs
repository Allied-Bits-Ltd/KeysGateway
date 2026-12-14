// Transit interoperability check with VaultSharp (a test tool, never a gateway dependency).
//
// The same scenario as interop/vault-clients/transit_hvac_interop.py, through client.V1.Secrets.Transit: create, read
// (into VaultSharp's EncryptionKeyInfo, including the `type` enum and the numeric `auto_rotate_period`), list, encrypt,
// decrypt, rotate, rewrap, data keys, batches, config and delete. Nothing secret is printed.

using System.Net;
using System.Text;

using VaultSharp;
using VaultSharp.Core;
using VaultSharp.V1.SecretsEngines.Transit;

internal static class TransitScenario
{
    private const string Mount = "transit";

    public static async Task<List<Dictionary<string, object>>> RunAsync(IVaultClient client, string prefix)
    {
        ITransitSecretsEngine transit = client.V1.Secrets.Transit;
        string key = prefix + "-" + Guid.NewGuid().ToString("N")[..8];
        string plain = B64("transit vaultsharp interop");
        string ct1 = string.Empty, ct2 = string.Empty;
        List<string> batch = [];
        List<Dictionary<string, object>> results = [];

        async Task Step(string name, Func<Task<string>> body)
        {
            try
            {
                results.Add(new() { ["step"] = name, ["passed"] = true, ["detail"] = await body() });
            }
            catch (Exception ex)
            {
                results.Add(new() { ["step"] = name, ["passed"] = false, ["detail"] = Describe(ex) });
            }
        }

        await Step("create_key", async () =>
        {
            // VaultSharp sends every option: convergent_encryption, derived, exportable and allow_plaintext_backup as
            // false, type, and auto_rotate_period 0.
            await transit.CreateEncryptionKeyAsync(key, new CreateKeyRequestOptions { Type = TransitKeyType.aes256_gcm96 }, Mount);
            return "created";
        });

        await Step("read_key", async () =>
        {
            EncryptionKeyInfo k = (await transit.ReadEncryptionKeyAsync(key, Mount)).Data;
            Expect(k.Name == key && k.Type == TransitKeyType.aes256_gcm96, "name/type");
            Expect(k.LatestVersion == 1 && k.Keys.Count == 1 && k.Keys.ContainsKey("1"), "versions");
            Expect(k.AutoRotatePeriod == 0 && !k.DeletionAllowed && !k.Derived && !k.Exportable, "settings");
            Expect(k.SupportsEncryption && k.SupportsDecryption && k.MinimumDecryptionVersion == 1, "capabilities");
            return "EncryptionKeyInfo: type aes256_gcm96, auto_rotate_period 0, version 1";
        });

        await Step("list_keys", async () =>
        {
            var l = await transit.ReadAllEncryptionKeysAsync(Mount);
            Expect(l.Data.Keys.Contains(key), "not listed");
            return "listed";
        });

        await Step("encrypt", async () =>
        {
            // EncryptionItem also sends type and convergent_encryption, and key_version only when set.
            var r = await transit.EncryptAsync(key, new EncryptRequestOptions { Base64EncodedPlainText = plain }, Mount);
            Expect(VersionOf(r.Data.CipherText) == 1 && r.Data.KeyVersion == 1, "version");
            ct1 = r.Data.CipherText;
            return "vault:v1";
        });

        await Step("decrypt", async () =>
        {
            var r = await transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = ct1 }, Mount);
            Expect(r.Data.Base64EncodedPlainText == plain, "plaintext differs");
            return "round trip";
        });

        await Step("rotate", async () =>
        {
            await transit.RotateEncryptionKeyAsync(key, Mount);
            EncryptionKeyInfo k = (await transit.ReadEncryptionKeyAsync(key, Mount)).Data;
            Expect(k.LatestVersion == 2 && k.Keys.Count == 2, "versions");
            return "latest_version 2";
        });

        await Step("encrypt_key_version", async () =>
        {
            var r = await transit.EncryptAsync(key, new EncryptRequestOptions { Base64EncodedPlainText = plain, KeyVersion = 1 }, Mount);
            Expect(VersionOf(r.Data.CipherText) == 1, "version");
            return "vault:v1 with key_version 1";
        });

        await Step("rewrap", async () =>
        {
            // RewrapItem's key_version is not nullable: VaultSharp sends 0 (latest).
            var r = await transit.RewrapAsync(key, new RewrapRequestOptions { CipherText = ct1 }, Mount);
            Expect(VersionOf(r.Data.CipherText) == 2 && r.Data.KeyVersion == 2, "version");
            ct2 = r.Data.CipherText;
            var back = await transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = ct2 }, Mount);
            Expect(back.Data.Base64EncodedPlainText == plain, "rewrapped plaintext differs");
            return "v1 -> v2 (key_version 0 sent), round trip";
        });

        await Step("datakey_plaintext", async () =>
        {
            var r = await transit.GenerateDataKeyAsync(key, new DataKeyRequestOptions { DataKeyType = TransitDataKeyType.plaintext, Bits = 256 }, Mount);
            Expect(Convert.FromBase64String(r.Data.Base64EncodedPlainText).Length == 32 && r.Data.KeyVersion == 2, "data key");
            var back = await transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = r.Data.CipherText }, Mount);
            Expect(back.Data.Base64EncodedPlainText == r.Data.Base64EncodedPlainText, "wrapped data key differs");
            return "32-byte data key, unwraps";
        });

        await Step("datakey_wrapped", async () =>
        {
            var r = await transit.GenerateDataKeyAsync(key, new DataKeyRequestOptions { DataKeyType = TransitDataKeyType.wrapped, Bits = 512 }, Mount);
            Expect(string.IsNullOrEmpty(r.Data.Base64EncodedPlainText), "plaintext returned");
            var back = await transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = r.Data.CipherText }, Mount);
            Expect(Convert.FromBase64String(back.Data.Base64EncodedPlainText).Length == 64, "data key length");
            return "64-byte data key, wrapped only";
        });

        await Step("batch_encrypt", async () =>
        {
            var r = await transit.EncryptAsync(key, new EncryptRequestOptions
            {
                BatchedEncryptionItems = [new() { Base64EncodedPlainText = B64("one") }, new() { Base64EncodedPlainText = string.Empty }, new() { Base64EncodedPlainText = B64("three") }],
            }, Mount);
            Expect(r.Data.BatchedResults.Count == 3 && r.Data.BatchedResults.All(c => VersionOf(c.CipherText) == 2), "batch results");
            batch = [.. r.Data.BatchedResults.Select(c => c.CipherText)];
            return "3 items, vault:v2";
        });

        await Step("batch_decrypt", async () =>
        {
            var r = await transit.DecryptAsync(key, new DecryptRequestOptions { BatchedDecryptionItems = [.. batch.Select(c => new DecryptionItem { CipherText = c })] }, Mount);
            string?[] got = [.. r.Data.BatchedResults.Select(p => p.Base64EncodedPlainText)];
            Expect(got.Length == 3 && got[0] == B64("one") && string.IsNullOrEmpty(got[1]) && got[2] == B64("three"), "plaintexts");
            return "3 items, round trip";
        });

        await Step("batch_rewrap", async () =>
        {
            var r = await transit.RewrapAsync(key, new RewrapRequestOptions { BatchedRewrapItems = [new() { CipherText = ct1 }, new() { CipherText = ct2 }] }, Mount);
            Expect(r.Data.BatchedResults.Count == 2 && r.Data.BatchedResults.All(c => VersionOf(c.CipherText) == 2), "versions");
            return "2 items -> v2";
        });

        await Step("batch_partial_failure", async () =>
        {
            await ExpectError(HttpStatusCode.BadRequest, null, () => transit.DecryptAsync(key, new DecryptRequestOptions
            {
                BatchedDecryptionItems = [new() { CipherText = ct2 }, new() { CipherText = Tamper(ct2) }],
            }, Mount));
            return "VaultApiException 400";
        });

        await Step("decrypt_tampered", async () =>
        {
            await ExpectError(HttpStatusCode.BadRequest, "cipher: message authentication failed", () => transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = Tamper(ct2) }, Mount));
            return "400 'cipher: message authentication failed'";
        });

        await Step("read_missing_key", async () =>
        {
            await ExpectError(HttpStatusCode.NotFound, null, () => transit.ReadEncryptionKeyAsync(key + "-missing", Mount));
            return "404";
        });

        await Step("config_min_decryption", async () =>
        {
            // UpdateKeyRequestOptions sends every field: exportable and allow_plaintext_backup false,
            // min_encryption_version 0 and auto_rotate_period 0.
            await transit.UpdateEncryptionKeyConfigAsync(key, new UpdateKeyRequestOptions { MinimumDecryptionVersion = 2 }, Mount);
            EncryptionKeyInfo k = (await transit.ReadEncryptionKeyAsync(key, Mount)).Data;
            Expect(k.MinimumDecryptionVersion == 2 && k.Keys.Count == 1, "config not applied");
            await ExpectError(HttpStatusCode.BadRequest, "disallowed by policy (too old)", () => transit.DecryptAsync(key, new DecryptRequestOptions { CipherText = ct1 }, Mount));
            return "min_decryption_version 2, v1 refused (too old)";
        });

        await Step("delete_not_allowed", async () =>
        {
            await ExpectError(HttpStatusCode.BadRequest, "deletion is not allowed for this key", () => transit.DeleteEncryptionKeyAsync(key, Mount));
            return "400 'deletion is not allowed for this key'";
        });

        await Step("delete_key", async () =>
        {
            // This config call also sends min_decryption_version 0, which Vault takes as 1.
            await transit.UpdateEncryptionKeyConfigAsync(key, new UpdateKeyRequestOptions { DeletionAllowed = true }, Mount);
            await transit.DeleteEncryptionKeyAsync(key, Mount);
            await ExpectError(HttpStatusCode.NotFound, null, () => transit.ReadEncryptionKeyAsync(key, Mount));
            return "deleted, read 404";
        });

        return results;
    }

    private static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    private static int VersionOf(string ciphertext)
    {
        Expect(ciphertext.StartsWith("vault:v", StringComparison.Ordinal), "not a vault ciphertext");
        return int.Parse(ciphertext.Split(':')[1][1..], System.Globalization.CultureInfo.InvariantCulture);
    }

    // The same ciphertext with the last byte of its tag flipped (still valid Base64 of the same length).
    private static string Tamper(string ciphertext)
    {
        int colon = ciphertext.LastIndexOf(':');
        byte[] raw = Convert.FromBase64String(ciphertext[(colon + 1)..]);
        raw[^1] ^= 0x01;
        return ciphertext[..(colon + 1)] + Convert.ToBase64String(raw);
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException("expectation failed: " + message);
        }
    }

    private static async Task ExpectError(HttpStatusCode status, string? text, Func<Task> call)
    {
        try
        {
            await call();
        }
        catch (VaultApiException ex) when (ex.HttpStatusCode == status)
        {
            Expect(text is null || (ex.ApiErrors ?? []).Any(e => e.Contains(text, StringComparison.Ordinal)), "error text: " + string.Join("; ", ex.ApiErrors ?? []));
            return;
        }

        throw new InvalidOperationException($"expected HTTP {(int)status}");
    }

    private static string Describe(Exception ex)
    {
        string text = ex is VaultApiException api
            ? $"VaultApiException {(int)api.HttpStatusCode}: {string.Join("; ", api.ApiErrors ?? [])}"
            : ex.GetType().Name + ": " + ex.Message;
        text = text.ReplaceLineEndings(" ");
        return text.Length > 300 ? text[..300] : text;
    }
}
