using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>Transit encrypt, decrypt, rewrap and datakey.</summary>
public sealed class TransitServiceCryptoTests
{
    private const GatewayPermissions All =
        GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle;

    private static readonly byte[] Secret = Encoding.UTF8.GetBytes("the quick brown fox jumps over the lazy dog");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task EncryptDecrypt_RoundTrip_LatestVersion()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 1);

        TransitItemResult encrypted = await env.EncryptOneAsync("orders", Secret);

        Assert.Equal(TransitItemError.None, encrypted.Error);
        Assert.Equal(2, encrypted.KeyVersion);
        Assert.StartsWith("vault:v2:", encrypted.Ciphertext, StringComparison.Ordinal);
        Assert.Null(encrypted.Plaintext);
        TransitItemResult decrypted = await env.DecryptOneAsync("orders", encrypted.Ciphertext!);
        Assert.Equal(TransitItemError.None, decrypted.Error);
        Assert.Equal(2, decrypted.KeyVersion);
        Assert.Null(decrypted.Ciphertext);
        Assert.Equal(Secret, decrypted.Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task EncryptDecrypt_EmptyPlaintext()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitItemResult encrypted = await env.EncryptOneAsync("orders", []);
        TransitItemResult decrypted = await env.DecryptOneAsync("orders", encrypted.Ciphertext!);

        Assert.Equal(TransitItemError.None, decrypted.Error);
        Assert.Equal(0, decrypted.Plaintext!.Length);
    }

    [Fact]
    public async Task Encrypt_KeyVersion_UsesThatVersion()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);

        TransitItemResult first = await env.EncryptOneAsync("orders", Secret, keyVersion: 1);
        TransitItemResult latest = await env.EncryptOneAsync("orders", Secret, keyVersion: 0);

        Assert.Equal(1, first.KeyVersion);
        Assert.StartsWith("vault:v1:", first.Ciphertext, StringComparison.Ordinal);
        Assert.Equal(3, latest.KeyVersion);
        TransitItemResult decrypted = await env.DecryptOneAsync("orders", first.Ciphertext!);
        Assert.Equal(1, decrypted.KeyVersion);
        Assert.Equal(Secret, decrypted.Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task Encrypt_IgnoresMinEncryptionAsDefault()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 4);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinEncryptionVersion = 2 });

        TransitItemResult encrypted = await env.EncryptOneAsync("orders", Secret);

        Assert.Equal(5, encrypted.KeyVersion);
        Assert.StartsWith("vault:v5:", encrypted.Ciphertext, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Encrypt_KeyVersionBelowMinEncryption_ItemError()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinEncryptionVersion = 2 });

        TransitItemResult result = await env.EncryptOneAsync("orders", Secret, keyVersion: 1);

        Assert.Equal(TransitItemError.VersionBelowMinEncryption, result.Error);
        Assert.Null(result.Ciphertext);
        Assert.Equal(2, (await env.EncryptOneAsync("orders", Secret, keyVersion: 2)).KeyVersion);
    }

    [Fact]
    public async Task Encrypt_KeyVersionAboveLatest_ItemError()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);

        TransitItemResult result = await env.EncryptOneAsync("orders", Secret, keyVersion: 4);

        Assert.Equal(TransitItemError.VersionTooNew, result.Error);
        Assert.Null(result.Ciphertext);
    }

    [Fact]
    public async Task Encrypt_KeyVersionBelowMinDecryption_ItemError()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 }); // min_encryption_version stays 0

        TransitItemResult result = await env.EncryptOneAsync("orders", Secret, keyVersion: 1);

        Assert.Equal(TransitItemError.VersionTooOld, result.Error);
        Assert.Null(result.Ciphertext);
        TransitItemResult allowed = await env.EncryptOneAsync("orders", Secret, keyVersion: 2);
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", allowed.Ciphertext!)).Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task RewrapAndDataKey_KeyVersionBelowMinDecryption_Refused()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 });

        TransitItemResult rewrapped = Assert.Single(await env.Transit.RewrapAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext, KeyVersion = 1 }], Ct));
        GatewayException dataKey = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, 1, true, Ct));

        Assert.Equal(TransitItemError.VersionTooOld, rewrapped.Error);
        Assert.Null(rewrapped.Ciphertext);
        Assert.Equal(GatewayError.InvalidRequest, dataKey.Error);
    }

    [Fact]
    public async Task Decrypt_VersionBelowMinDecryption_ItemError_VersionTooOld()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string old = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 });

        TransitItemResult result = await env.DecryptOneAsync("orders", old);

        Assert.Equal(TransitItemError.VersionTooOld, result.Error);
        Assert.Null(result.Plaintext);
    }

    [Fact]
    public async Task Decrypt_VersionAboveLatest_VersionTooNew()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        string forged = "vault:v9:" + ciphertext["vault:v1:".Length..];

        TransitItemResult result = await env.DecryptOneAsync("orders", forged);

        Assert.Equal(TransitItemError.VersionTooNew, result.Error);
        Assert.Null(result.Plaintext);
    }

    [Theory]
    [InlineData(0)] // nonce
    [InlineData(20)] // ciphertext
    [InlineData(-1)] // tag
    public async Task Decrypt_TamperedCiphertextFails(int position)
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        byte[] payload = Convert.FromBase64String(ciphertext["vault:v1:".Length..]);
        payload[position < 0 ? payload.Length - 1 : position] ^= 0x01;

        TransitItemResult result = await env.DecryptOneAsync("orders", TransitCiphertext.Format(1, payload));

        Assert.Equal(TransitItemError.DecryptionFailed, result.Error);
        Assert.Null(result.Plaintext);
    }

    [Fact]
    public async Task Decrypt_OtherKeysCiphertextFails()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        await env.CreateAsync("invoices");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;

        Assert.Equal(TransitItemError.DecryptionFailed, (await env.DecryptOneAsync("invoices", ciphertext)).Error);
    }

    [Theory]
    [InlineData(null, TransitItemError.CiphertextMissing)]
    [InlineData("", TransitItemError.BadCiphertextPrefix)]
    [InlineData("abc", TransitItemError.BadCiphertextPrefix)]
    [InlineData("vault:v0:AAAA", TransitItemError.BadCiphertextVersion)]
    [InlineData("vault:v01:AAAA", TransitItemError.BadCiphertextVersion)]
    [InlineData("vault:v-1:AAAA", TransitItemError.BadCiphertextVersion)]
    [InlineData("vault:v1:@@@", TransitItemError.BadCiphertextBase64)]
    [InlineData("vault:v1:AAAA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", TransitItemError.BadCiphertextBase64)]
    [InlineData("short", TransitItemError.CiphertextTooShort)]
    [InlineData("nonce-only", TransitItemError.DecryptionFailed)]
    [InlineData("no-tag", TransitItemError.DecryptionFailed)]
    public async Task Decrypt_Malformed_ItemError(string? ciphertext, TransitItemError expected)
    {
        using Env env = new();
        await env.CreateAsync("orders");

        // As Vault: shorter than a nonce is a length error; a nonce without a full tag fails authentication.
        string? text = ciphertext switch
        {
            "short" => TransitCiphertext.Format(1, new byte[11]),
            "nonce-only" => TransitCiphertext.Format(1, new byte[12]),
            "no-tag" => TransitCiphertext.Format(1, new byte[27]),
            _ => ciphertext,
        };

        IReadOnlyList<TransitItemResult> results = await env.Transit.DecryptAsync(env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = text }], Ct);

        TransitItemResult result = Assert.Single(results);
        Assert.Equal(expected, result.Error);
        Assert.Null(result.Plaintext);
    }

    [Fact]
    public async Task Decrypt_IgnoresContextOnNonDerivedKey()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitItemResult encrypted = Assert.Single(await env.Transit.EncryptAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret), ContextLength = 40 }], null, Ct));
        TransitItemResult decrypted = Assert.Single(await env.Transit.DecryptAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = encrypted.Ciphertext, ContextLength = 40 }], Ct));

        Assert.Equal(TransitItemError.None, encrypted.Error);
        Assert.Equal(Secret, decrypted.Plaintext!.Span.ToArray());

        // The context is not bound: a ciphertext made without one decrypts with one, and the other way round.
        TransitItemResult plain = await env.EncryptOneAsync("orders", Secret);
        TransitItemResult withContext = Assert.Single(await env.Transit.DecryptAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = plain.Ciphertext, ContextLength = 12 }], Ct));
        Assert.Equal(Secret, withContext.Plaintext!.Span.ToArray());
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", encrypted.Ciphertext!)).Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task Encrypt_NonceGiven_ItemError_NonceNotSupported()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitItemResult result = Assert.Single(await env.Transit.EncryptAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret), HasNonce = true }], null, Ct));

        Assert.Equal(TransitItemError.NonceNotSupported, result.Error);
        Assert.Null(result.Ciphertext);
    }

    [Fact]
    public async Task Encrypt_PlaintextMissing_ItemError()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitItemResult result = Assert.Single(await env.Transit.EncryptAsync(env.Client, env.Mount, "orders", [new TransitItem()], null, Ct));

        Assert.Equal(TransitItemError.PlaintextMissing, result.Error);
    }

    [Fact]
    public async Task Rewrap_MovesToLatest_PlaintextUnchanged()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string old = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        IReadOnlyList<TransitItemResult> results = await env.Transit.RewrapAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = old, Reference = "a" }, new TransitItem { Ciphertext = old, KeyVersion = 2 }], Ct);

        Assert.Equal(TransitItemError.None, results[0].Error);
        Assert.Equal(3, results[0].KeyVersion);
        Assert.Equal("a", results[0].Reference);
        Assert.StartsWith("vault:v3:", results[0].Ciphertext, StringComparison.Ordinal);
        Assert.Null(results[0].Plaintext);
        Assert.StartsWith("vault:v2:", results[1].Ciphertext, StringComparison.Ordinal);
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", results[0].Ciphertext!)).Plaintext!.Span.ToArray());
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", results[1].Ciphertext!)).Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task Rewrap_ItemErrors()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string good = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;

        IReadOnlyList<TransitItemResult> results = await env.Transit.RewrapAsync(
            env.Client,
            env.Mount,
            "orders",
            [new TransitItem { Ciphertext = "nope" }, new TransitItem { Ciphertext = good, KeyVersion = 5 }, new TransitItem()],
            Ct);

        Assert.Equal([TransitItemError.BadCiphertextPrefix, TransitItemError.VersionTooNew, TransitItemError.CiphertextMissing], results.Select(r => r.Error));
        Assert.All(results, r => Assert.Null(r.Ciphertext));
    }

    [Fact]
    public async Task Rewrap_NeedsEncryptAndDecrypt()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;

        foreach (GatewayPermissions lacking in new[] { GatewayPermissions.Encrypt, GatewayPermissions.Decrypt })
        {
            GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RewrapAsync(
                env.Client with { Permissions = All & ~lacking }, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct));
            Assert.Equal(GatewayError.PermissionDenied, ex.Error);
        }

        IReadOnlyList<TransitItemResult> ok = await env.Transit.RewrapAsync(
            env.Client with { Permissions = GatewayPermissions.Encrypt | GatewayPermissions.Decrypt }, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct);
        Assert.Equal(TransitItemError.None, Assert.Single(ok).Error);
    }

    [Theory]
    [InlineData(128, 16)]
    [InlineData(256, 32)]
    [InlineData(512, 64)]
    [InlineData(0, -1)]
    [InlineData(100, -1)]
    [InlineData(-256, -1)]
    [InlineData(1024, -1)]
    public async Task DataKey_Bits(int bits, int bytes)
    {
        using Env env = new();
        await env.CreateAsync("orders");

        if (bytes < 0)
        {
            GatewayException ex = await Assert.ThrowsAsync<GatewayException>(
                () => env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", bits, null, true, Ct));
            Assert.Equal(GatewayError.InvalidRequest, ex.Error);
            Assert.Equal("invalid bit length", ex.Message);
            return;
        }

        TransitDataKey key = await env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", bits, null, true, Ct);
        using KeyMaterial plaintext = key.Plaintext!;
        Assert.Equal(bytes, plaintext.Length);
        Assert.Equal(1, key.KeyVersion);
    }

    [Fact]
    public async Task DataKey_Wrapped_HasNoPlaintext()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitDataKey key = await env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, null, false, Ct);

        Assert.Null(key.Plaintext);
        Assert.StartsWith("vault:v1:", key.Ciphertext, StringComparison.Ordinal);
        Assert.Equal(32, (await env.DecryptOneAsync("orders", key.Ciphertext)).Plaintext!.Length);
    }

    [Fact]
    public async Task DataKey_CiphertextDecryptsToPlaintext()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);

        TransitDataKey key = await env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 512, 2, true, Ct);

        Assert.Equal(2, key.KeyVersion);
        Assert.StartsWith("vault:v2:", key.Ciphertext, StringComparison.Ordinal);
        using KeyMaterial plaintext = key.Plaintext!;
        TransitItemResult decrypted = await env.DecryptOneAsync("orders", key.Ciphertext);
        Assert.True(plaintext.FixedTimeEquals(decrypted.Plaintext!.Span));
    }

    [Fact]
    public async Task DataKey_VersionRules()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 2);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinEncryptionVersion = 2 });

        GatewayException below = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, 1, false, Ct));
        GatewayException above = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, 4, false, Ct));

        Assert.Equal(GatewayError.InvalidRequest, below.Error);
        Assert.Equal(GatewayError.InvalidRequest, above.Error);
        Assert.Equal(3, (await env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, null, false, Ct)).KeyVersion);
    }

    [Fact]
    public async Task Encrypt_AutoCreate_WithCreate_CreatesKey()
    {
        using Env env = new();

        TransitItemResult result = Assert.Single(await env.Transit.EncryptAsync(
            env.Client, env.Mount, "fresh", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], new TransitKeySettings(), Ct));

        Assert.Equal(TransitItemError.None, result.Error);
        Assert.Equal(1, result.KeyVersion);
        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "fresh", Ct);
        Assert.Equal("aes256-gcm96", info!.Type);
        Assert.Equal(Secret, (await env.DecryptOneAsync("fresh", result.Ciphertext!)).Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task Encrypt_AutoCreate_UnsupportedSettings_Refused()
    {
        using Env env = new();

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            env.Client, env.Mount, "fresh", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], new TransitKeySettings { Type = "chacha20-poly1305" }, Ct));

        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "fresh", Ct));
    }

    [Fact]
    public async Task Encrypt_AutoCreate_WithoutCreate_PermissionDenied()
    {
        using Env env = new();
        GatewayPrincipal client = env.Client with { Permissions = GatewayPermissions.TransitClient };

        // As Vault: an encrypt that would create the key is a create, which the principal may not do.
        GatewayException noCreate = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            client, env.Mount, "fresh", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], new TransitKeySettings(), Ct));
        GatewayException notRequested = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            env.Client, env.Mount, "fresh", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], null, Ct));

        Assert.Equal(GatewayError.PermissionDenied, noCreate.Error);
        Assert.Equal("permission denied", noCreate.Message);
        Assert.Equal(GatewayError.InvalidRequest, notRequested.Error);
        Assert.Equal("encryption key not found", notRequested.Message);
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "fresh", Ct));
        Assert.Empty(await env.RecordsAsync());
    }

    [Fact]
    public async Task Decrypt_MissingKey_KeyNotFound()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;

        List<GatewayException> errors =
        [
            await Assert.ThrowsAsync<GatewayException>(() => env.Transit.DecryptAsync(env.Client, env.Mount, "nope", [new TransitItem { Ciphertext = ciphertext }], Ct)),
            await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RewrapAsync(env.Client, env.Mount, "nope", [new TransitItem { Ciphertext = ciphertext }], Ct)),
            await Assert.ThrowsAsync<GatewayException>(() => env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "nope", 256, null, true, Ct)),
        ];

        Assert.All(errors, ex =>
        {
            Assert.Equal(GatewayError.InvalidRequest, ex.Error);
            Assert.Equal("encryption key not found", ex.Message);
        });
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "nope", Ct));
        Assert.Single(await env.RecordsAsync());
    }

    [Fact]
    public async Task Batch_MixedResults_InOrder_WithReferences()
    {
        using Env env = new();
        await env.CreateAsync("orders", rotations: 1);
        byte[] other = [1, 2, 3];

        IReadOnlyList<TransitItemResult> encrypted = await env.Transit.EncryptAsync(
            env.Client,
            env.Mount,
            "orders",
            [
                new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret), Reference = "r1" },
                new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret), HasNonce = true, Reference = "r2" },
                new TransitItem { Plaintext = KeyMaterial.CopyFrom(other), KeyVersion = 1, Reference = "r3" },
                new TransitItem { Plaintext = KeyMaterial.CopyFrom(other), KeyVersion = 7 },
            ],
            null,
            Ct);

        Assert.Equal(["r1", "r2", "r3", null], encrypted.Select(r => r.Reference));
        Assert.Equal([TransitItemError.None, TransitItemError.NonceNotSupported, TransitItemError.None, TransitItemError.VersionTooNew], encrypted.Select(r => r.Error));
        Assert.Equal([2, 1], new[] { encrypted[0].KeyVersion, encrypted[2].KeyVersion });

        IReadOnlyList<TransitItemResult> decrypted = await env.Transit.DecryptAsync(
            env.Client,
            env.Mount,
            "orders",
            [
                new TransitItem { Ciphertext = encrypted[2].Ciphertext, Reference = "a" },
                new TransitItem { Ciphertext = "garbage", Reference = "b" },
                new TransitItem { Ciphertext = encrypted[0].Ciphertext, Reference = "c" },
            ],
            Ct);

        Assert.Equal(["a", "b", "c"], decrypted.Select(r => r.Reference));
        Assert.Equal([TransitItemError.None, TransitItemError.BadCiphertextPrefix, TransitItemError.None], decrypted.Select(r => r.Error));
        Assert.Equal(other, decrypted[0].Plaintext!.Span.ToArray());
        Assert.Null(decrypted[1].Plaintext);
        Assert.Equal(Secret, decrypted[2].Plaintext!.Span.ToArray());
    }

    [Fact]
    public async Task Batch_OverCap_Refused()
    {
        using Env env = new();
        await env.CreateAsync("orders");

        TransitItem[] tooMany = [.. Enumerable.Range(0, 1001).Select(_ => new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) })];
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(env.Client, env.Mount, "orders", tooMany, null, Ct));
        GatewayException decrypt = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.DecryptAsync(env.Client, env.Mount, "orders", [.. Enumerable.Range(0, 1001).Select(_ => new TransitItem())], Ct));

        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Equal(GatewayError.InvalidRequest, decrypt.Error);
        IReadOnlyList<TransitItemResult> max = await env.Transit.EncryptAsync(env.Client, env.Mount, "orders", tooMany[..1000], null, Ct);
        Assert.Equal(1000, max.Count);
        Assert.All(max, r => Assert.Equal(TransitItemError.None, r.Error));
    }

    [Fact]
    public async Task Cache_HitAfterFirstUse_NoSecondUnwrap()
    {
        using Env env = new(cacheTtl: TimeSpan.FromMinutes(15));
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        int afterFirst = env.Protector.Unwraps;

        await env.EncryptOneAsync("orders", Secret);
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", ciphertext)).Plaintext!.Span.ToArray());
        await env.Transit.GenerateDataKeyAsync(env.Client, env.Mount, "orders", 256, null, false, Ct);

        Assert.Equal(afterFirst, env.Protector.Unwraps);
        Assert.Equal(1, env.Cache!.Count);

        // After the TTL the version is unwrapped once more.
        env.Fixture.Clock.Advance(TimeSpan.FromMinutes(16));
        await env.EncryptOneAsync("orders", Secret);
        Assert.Equal(afterFirst + 1, env.Protector.Unwraps);
    }

    [Fact]
    public async Task Cache_StaleCopy_IsDiscarded()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(logs.CreateLogger<TransitService>(), cacheTtl: TimeSpan.FromMinutes(15));
        await env.CreateAsync("orders");
        await env.EncryptOneAsync("orders", Secret);
        TransitStoredVersion stored = await env.StoredVersionAsync("orders", 1);
        env.Cache!.Put(env.Fixture.Namespace, stored.RecordId, new byte[64]); // a copy that does not match the document
        int before = env.Protector.Unwraps;

        TransitItemResult encrypted = await env.EncryptOneAsync("orders", Secret);

        Assert.Equal(before + 1, env.Protector.Unwraps);
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", encrypted.Ciphertext!)).Plaintext!.Span.ToArray());
        CollectingLoggerFactory.LogEntry stale = Assert.Single(logs.Entries, e => e.EventId == 1556);
        Assert.Equal(LogLevel.Debug, stale.Level);
        Assert.Contains("version 1", stale.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cache_Off_UnwrapsEveryTime(bool zeroTtl)
    {
        using Env env = new(cacheTtl: zeroTtl ? TimeSpan.Zero : null);
        await env.CreateAsync("orders");
        await env.EncryptOneAsync("orders", Secret);
        int before = env.Protector.Unwraps;

        await env.EncryptOneAsync("orders", Secret);
        await env.EncryptOneAsync("orders", Secret);
        Assert.Equal(before + 2, env.Protector.Unwraps);

        // Within one request each version is unwrapped once, however many items use it.
        await env.Transit.EncryptAsync(
            env.Client, env.Mount, "orders", [.. Enumerable.Range(0, 5).Select(_ => new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) })], null, Ct);
        Assert.Equal(before + 3, env.Protector.Unwraps);
    }

    [Fact]
    public async Task Rotate_SeenByOtherInstanceWithWarmCache()
    {
        using Env env = new(cacheTtl: TimeSpan.FromMinutes(15));
        using TransitKeyCache otherCache = new(TimeSpan.FromMinutes(15), env.Fixture.Clock);
        using TransitService other = env.NewTransit(cache: otherCache);
        await env.CreateAsync("orders");
        string old = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", old)).Plaintext!.Span.ToArray()); // cache of A is warm

        await other.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await other.ConfigureKeyAsync(env.Client, env.Mount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 }, Ct);

        TransitItemResult encrypted = await env.EncryptOneAsync("orders", Secret);
        Assert.Equal(2, encrypted.KeyVersion);
        Assert.Equal(TransitItemError.VersionTooOld, (await env.DecryptOneAsync("orders", old)).Error);
        Assert.Equal(Secret, (await env.DecryptOneAsync("orders", encrypted.Ciphertext!)).Plaintext!.Span.ToArray());
    }

    [Theory]
    [InlineData("encrypt", GatewayPermissions.Encrypt)]
    [InlineData("datakey", GatewayPermissions.Encrypt)]
    [InlineData("decrypt", GatewayPermissions.Decrypt)]
    [InlineData("rewrap", GatewayPermissions.Encrypt | GatewayPermissions.Decrypt)]
    public async Task Permissions(string operation, GatewayPermissions needed)
    {
        using Env env = new();
        await env.CreateAsync("orders");
        string ciphertext = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;

        GatewayPrincipal lacking = env.Client with { Permissions = All & ~needed };
        GatewayPrincipal foreign = env.Client with { Namespace = NamespaceId.Parse("other"), Permissions = All };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => RunAsync(lacking))).Error);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => RunAsync(foreign))).Error);
        await RunAsync(env.Client with { Permissions = needed });

        Task RunAsync(GatewayPrincipal p) => operation switch
        {
            "encrypt" => env.Transit.EncryptAsync(p, env.Mount, "orders", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], null, Ct),
            "datakey" => env.Transit.GenerateDataKeyAsync(p, env.Mount, "orders", 256, null, false, Ct),
            "decrypt" => env.Transit.DecryptAsync(p, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct),
            _ => env.Transit.RewrapAsync(p, env.Mount, "orders", [new TransitItem { Ciphertext = ciphertext }], Ct),
        };
    }

    [Fact]
    public async Task Integrity_TamperedMaterialMac_Refused()
    {
        using Env env = new();
        await env.CreateAsync("orders");
        await env.CreateAsync("invoices");
        TransitStoredVersion orders = await env.StoredVersionAsync("orders", 1);
        TransitStoredVersion invoices = await env.StoredVersionAsync("invoices", 1);

        // A key document that points at another key's record is refused rather than used.
        await env.ReplaceVersionAsync("orders", orders with { RecordId = invoices.RecordId, Uid = invoices.Uid, MaterialMac = invoices.MaterialMac });

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            env.Client, env.Mount, "orders", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], null, Ct));
        Assert.Equal(GatewayError.IntegrityFailure, ex.Error);
    }

    [Fact]
    public async Task Logs_DecisionsAndRefusals_AndNeverSecrets()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(logs.CreateLogger<TransitService>(), cacheTtl: TimeSpan.FromMinutes(15));
        GatewayPrincipal client = env.Client with { Id = "token-app" };
        List<string> ciphertexts = [];
        List<byte[]> plaintexts = [Secret];

        await env.Transit.EncryptAsync(client, env.Mount, "orders", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret), ContextLength = 40 }], new TransitKeySettings(), Ct);
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            client with { Permissions = GatewayPermissions.TransitClient }, env.Mount, "fresh", [new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) }], new TransitKeySettings(), Ct));
        string v1 = (await env.EncryptOneAsync("orders", Secret)).Ciphertext!;
        ciphertexts.Add(v1);
        await env.Transit.RotateKeyAsync(client, env.Mount, "orders", Ct);
        await env.ConfigAsync("orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 });
        TransitItemResult v2 = await env.EncryptOneAsync("orders", Secret);
        ciphertexts.Add(v2.Ciphertext!);
        Assert.Equal(TransitItemError.VersionTooOld, (await env.DecryptOneAsync("orders", v1)).Error);
        byte[] payload = Convert.FromBase64String(v2.Ciphertext!["vault:v2:".Length..]);
        payload[^1] ^= 1;
        Assert.Equal(TransitItemError.DecryptionFailed, (await env.DecryptOneAsync("orders", TransitCiphertext.Format(2, payload))).Error);
        Assert.Equal(TransitItemError.BadCiphertextPrefix, (await env.DecryptOneAsync("orders", "garbage")).Error);
        IReadOnlyList<TransitItemResult> batch = await env.Transit.DecryptAsync(
            client, env.Mount, "orders", [new TransitItem { Ciphertext = v2.Ciphertext }, new TransitItem { Ciphertext = "vault:v0:AAAA" }, new TransitItem { Ciphertext = v1 }], Ct);
        Assert.Equal(TransitItemError.None, batch[0].Error);
        TransitDataKey dataKey = await env.Transit.GenerateDataKeyAsync(client, env.Mount, "orders", 256, null, true, Ct);
        ciphertexts.Add(dataKey.Ciphertext);
        plaintexts.Add(dataKey.Plaintext!.Span.ToArray());
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.GenerateDataKeyAsync(client, env.Mount, "orders", 100, null, true, Ct));
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.EncryptAsync(
            client, env.Mount, "orders", [.. Enumerable.Range(0, 1001).Select(_ => new TransitItem { Plaintext = KeyMaterial.CopyFrom(Secret) })], null, Ct));
        IReadOnlyList<TransitItemResult> rewrapped = await env.Transit.RewrapAsync(client, env.Mount, "orders", [new TransitItem { Ciphertext = v2.Ciphertext }], Ct);
        ciphertexts.Add(rewrapped[0].Ciphertext!);
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.DecryptAsync(client, env.Mount, "nope", [new TransitItem { Ciphertext = v1 }], Ct));

        HashSet<int> seen = [.. logs.Entries.Select(e => e.EventId)];
        Assert.All([1550, 1551, 1552, 1553, 1554, 1555, 1557, 1558, 1559, 1560, 1561, 1562, 1563], id => Assert.Contains(id, seen));
        Assert.All(
            logs.Entries.Where(e => e.EventId is >= 1550 and < 1590),
            e => Assert.True(e.Level is LogLevel.Debug or LogLevel.Trace, $"{e.EventId} is {e.Level}"));
        string[] reasons = [.. logs.Entries.Where(e => e.EventId == 1551).Select(e => e.Message)];
        Assert.Contains(reasons, m => m.Contains("version-too-old", StringComparison.Ordinal));
        Assert.Contains(reasons, m => m.Contains("decrypt-failed", StringComparison.Ordinal));
        Assert.Contains(reasons, m => m.Contains("bad-ciphertext-prefix", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1552 && e.Message.Contains("bad-ciphertext-version", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1553 && e.Message.Contains("3 items, 2 failed", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1559 && e.Message.Contains("permission-missing", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1560 && e.Message.Contains("batch-too-large", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1524 && e.Message.Contains("nope", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 1510 && e.Message.Contains("auto-created", StringComparison.Ordinal));

        List<string> forms = [];
        foreach (byte[] bytes in plaintexts)
        {
            forms.AddRange(Forms(bytes));
        }

        foreach (string text in ciphertexts)
        {
            string encoded = text[(text.IndexOf(':', "vault:v".Length) + 1)..];
            forms.Add(encoded[..16]);
            forms.AddRange(Forms(Convert.FromBase64String(encoded)[..16]));
        }

        forms.AddRange(await env.KeyFormsAsync());
        Assert.All(logs.Entries, entry => Assert.All(forms, form => Assert.DoesNotContain(form, entry.Message, StringComparison.Ordinal)));
    }

    private static IEnumerable<string> Forms(byte[] bytes)
        => [Encoding.Latin1.GetString(bytes), Convert.ToBase64String(bytes), Convert.ToHexString(bytes), Convert.ToHexStringLower(bytes)];

    private sealed class Env : IDisposable
    {
        private readonly NamespaceKeyring keyring;

        public Env(ILogger<TransitService>? logger = null, TimeSpan? cacheTtl = null)
        {
            Fixture = new ServiceFixture();
            Protector = new CountingProtector(Fixture.Protector);
            Registry = new NamespaceRegistry([new GatewayNamespace(Fixture.Namespace, Fixture.Metadata, Fixture.Material, Protector, Fixture.Options)]);
            Cache = cacheTtl is { } ttl ? new TransitKeyCache(ttl, Fixture.Clock) : null;
            Transit = NewTransit(logger, Cache);
            Client = Fixture.Client with { Permissions = All };
            keyring = new NamespaceKeyring(Fixture.Clock, NullLogger.Instance);
        }

        public ServiceFixture Fixture { get; }

        public CountingProtector Protector { get; }

        public NamespaceRegistry Registry { get; }

        public TransitKeyCache? Cache { get; }

        public TransitService Transit { get; }

        public TransitMount Mount => Fixture.TransitMount;

        public GatewayPrincipal Client { get; }

        public TransitService NewTransit(ILogger<TransitService>? logger = null, TransitKeyCache? cache = null)
            => new(Registry, Fixture.Clock, logger ?? NullLogger<TransitService>.Instance, cache);

        public async Task CreateAsync(string name, int rotations = 0)
        {
            Assert.True(await Transit.CreateKeyAsync(Client, Mount, name, new TransitKeySettings(), Ct));
            for (int i = 0; i < rotations; i++)
            {
                await Transit.RotateKeyAsync(Client, Mount, name, Ct);
            }
        }

        public Task<TransitKeyInfo> ConfigAsync(string name, TransitKeyConfigChange change) => Transit.ConfigureKeyAsync(Client, Mount, name, change, Ct);

        public async Task<TransitItemResult> EncryptOneAsync(string name, byte[] plaintext, int? keyVersion = null)
        {
            using KeyMaterial material = KeyMaterial.CopyFrom(plaintext);
            return Assert.Single(await Transit.EncryptAsync(Client, Mount, name, [new TransitItem { Plaintext = material, KeyVersion = keyVersion }], null, Ct));
        }

        public async Task<TransitItemResult> DecryptOneAsync(string name, string ciphertext)
            => Assert.Single(await Transit.DecryptAsync(Client, Mount, name, [new TransitItem { Ciphertext = ciphertext }], Ct));

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            List<MaterialRecordInfo> records = [];
            await foreach (MaterialRecordInfo info in Fixture.Material.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                records.Add(info);
            }

            return records;
        }

        public async Task<TransitStoredVersion> StoredVersionAsync(string name, int version)
        {
            (TransitKeyDocument document, _, _) = await DocumentAsync(name);
            return document.Versions.Single(v => v.Version == version);
        }

        // Replaces a version entry in the live key document, signed with the namespace's keys (simulates a bad writer).
        public async Task ReplaceVersionAsync(string name, TransitStoredVersion replacement)
        {
            (TransitKeyDocument document, MetaEntry entry, NamespaceKeys keys) = await DocumentAsync(name);
            TransitKeyDocument updated = document with { Versions = [.. document.Versions.Select(v => v.Version == replacement.Version ? replacement : v)] };
            Assert.NotNull(await Fixture.Metadata.TryReplaceAsync(entry.Key, MetadataLayout.TransitDocument(keys, entry.Key, updated), entry.ETag, Ct));
        }

        // Every key version's material, whole and in halves, raw, Base64 and hex.
        public async Task<List<string>> KeyFormsAsync()
        {
            List<string> forms = [];
            foreach (MaterialRecordInfo info in await RecordsAsync())
            {
                ProtectedRecord record = (await Fixture.Material.GetAsync(new MaterialPartition(Fixture.Namespace), info.Id, Ct))!;
                (_, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, null, Fixture.Protector, Ct);
                using (material)
                {
                    foreach (byte[] bytes in new[] { material.Span.ToArray(), material.Span[..32].ToArray(), material.Span[32..].ToArray() })
                    {
                        forms.AddRange(Forms(bytes));
                    }
                }
            }

            Assert.NotEmpty(forms);
            return forms;
        }

        public void Dispose()
        {
            Transit.Dispose();
            keyring.Dispose();
            Cache?.Dispose();
            Fixture.Dispose();
        }

        private async Task<(TransitKeyDocument Document, MetaEntry Entry, NamespaceKeys Keys)> DocumentAsync(string name)
        {
            NamespaceKeys keys = await keyring.GetAsync(Registry.GetNamespace(Fixture.Namespace), Ct);
            string hash = MetadataLayout.TransitNameHash(keys, Mount.Path, name);
            MetaKey key = MetadataLayout.TransitKeyKey(Fixture.Namespace, hash, 1);
            MetaEntry entry = (await Fixture.Metadata.GetAsync(key, Ct))!;
            return (SignedDocuments.Verify<TransitKeyDocument>(keys, key, entry.Document.Body), entry, keys);
        }
    }

    // Counts unwrap calls, so tests can see whether key versions came from the cache.
    private sealed class CountingProtector(IKeyProtector inner) : IKeyProtector
    {
        private int unwraps;

        public int Unwraps => Volatile.Read(ref unwraps);

        public ProtectorCapabilities Capabilities => inner.Capabilities;

        public Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken)
            => inner.WrapAsync(dek, context, cancellationToken);

        public Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref unwraps);
            return inner.UnwrapAsync(wrapped, context, cancellationToken);
        }
    }
}
