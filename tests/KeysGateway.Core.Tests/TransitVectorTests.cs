using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core.Transit;

namespace KeysGateway.Core.Tests;

/// <summary>
/// Known-answer vectors: ciphertext made by real OpenBao and HashiCorp Vault servers with exported test-only keys
/// (<c>Fixtures/transit-vectors.json</c>) decrypts with the gateway's cipher, so the formats are the same.
/// </summary>
/// <remarks>
/// The reverse direction (gateway ciphertext decrypted by the reference servers) is checked by
/// <c>interop/vault-clients/transit-compare</c>: with <c>KEYSGATEWAY_TRANSIT_VECTOR_OUT</c> set, a test here writes the
/// gateway's ciphertexts under the fixture keys for it. Key bytes are never written to test output.
/// </remarks>
public sealed class TransitVectorTests
{
    private static readonly JsonObject Fixture = LoadFixture();

    public static TheoryData<string, int> Vectors()
    {
        TheoryData<string, int> data = [];
        foreach (JsonObject set in Sets())
        {
            for (int i = 0; i < set["vectors"]!.AsArray().Count; i++)
            {
                data.Add(set["source"]!.GetValue<string>(), i);
            }
        }

        return data;
    }

    [Fact]
    public void Fixture_HasFiveVectorsFromEachReferenceServer()
    {
        JsonObject[] sets = [.. Sets()];

        Assert.Equal(2, sets.Length);
        Assert.Contains(sets, s => s["source"]!.GetValue<string>().StartsWith("OpenBao", StringComparison.Ordinal));
        Assert.Contains(sets, s => s["source"]!.GetValue<string>().StartsWith("HashiCorp Vault", StringComparison.Ordinal));
        Assert.All(sets, s =>
        {
            Assert.Equal("test-only key, never use", s["note"]!.GetValue<string>());
            Assert.Equal("aes256-gcm96", s["type"]!.GetValue<string>());
            Assert.Equal([0, 1, 16, 32, 1000], s["vectors"]!.AsArray().Select(v => Convert.FromBase64String(v!["plaintext"]!.GetValue<string>()).Length));
        });
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void ReferenceCiphertext_DecryptsWithTheGatewaysCipher(string source, int index)
    {
        (byte[] key, byte[] plaintext, string ciphertext) = Vector(source, index);

        Assert.True(TransitCiphertext.TryParse(ciphertext, out int version, out byte[] payload, out TransitCiphertextError error), error.ToString());
        Assert.Equal(1, version);
        Assert.Equal(TransitCipher.NonceSize + plaintext.Length + TransitCipher.TagSize, payload.Length);
        using KeyMaterial? decrypted = TransitCipher.Decrypt(key, payload);
        Assert.NotNull(decrypted);
        Assert.True(decrypted.Span.SequenceEqual(plaintext));
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void ReferenceCiphertext_TamperedOrWithTheOtherKey_Fails(string source, int index)
    {
        (byte[] key, _, string ciphertext) = Vector(source, index);
        Assert.True(TransitCiphertext.TryParse(ciphertext, out _, out byte[] payload, out _));
        byte[] otherKey = Convert.FromBase64String(Sets().First(s => !string.Equals(s["source"]!.GetValue<string>(), source, StringComparison.Ordinal))["key"]!.GetValue<string>());
        byte[] tampered = (byte[])payload.Clone();
        tampered[TransitCipher.NonceSize] ^= 0x01;

        Assert.Null(TransitCipher.Decrypt(key, tampered));
        Assert.Null(TransitCipher.Decrypt(otherKey, payload));
    }

    [Fact]
    public void GatewayCiphertext_UnderTheFixtureKeys_ForTheReverseCheck()
    {
        string? path = Environment.GetEnvironmentVariable("KEYSGATEWAY_TRANSIT_VECTOR_OUT");
        if (string.IsNullOrEmpty(path))
        {
            Assert.Skip("Not executed: KEYSGATEWAY_TRANSIT_VECTOR_OUT is not set (see interop/vault-clients/transit-compare).");
        }

        // The gateway's ciphertext under each fixture key, for the reference servers to decrypt after importing the key.
        JsonArray sets = [];
        foreach (JsonObject set in Sets())
        {
            byte[] key = Convert.FromBase64String(set["key"]!.GetValue<string>());
            JsonArray vectors = [];
            foreach (JsonNode? vector in set["vectors"]!.AsArray())
            {
                string plaintext = vector!["plaintext"]!.GetValue<string>();
                string ciphertext = TransitCiphertext.Format(1, TransitCipher.Encrypt(key, Convert.FromBase64String(plaintext)));
                vectors.Add(new JsonObject { ["plaintext"] = plaintext, ["ciphertext"] = ciphertext });
            }

            // Only the source names the key: the output carries no key material; the comparison script reads the key from the fixture.
            sets.Add(new JsonObject { ["source"] = set["source"]!.GetValue<string>(), ["vectors"] = vectors });
        }

        File.WriteAllText(path, new JsonObject { ["sets"] = sets }.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    private static IEnumerable<JsonObject> Sets() => Fixture["sets"]!.AsArray().Select(s => s!.AsObject());

    private static (byte[] Key, byte[] Plaintext, string Ciphertext) Vector(string source, int index)
    {
        JsonObject set = Sets().Single(s => string.Equals(s["source"]!.GetValue<string>(), source, StringComparison.Ordinal));
        JsonNode vector = set["vectors"]![index]!;
        return (
            Convert.FromBase64String(set["key"]!.GetValue<string>()),
            Convert.FromBase64String(vector["plaintext"]!.GetValue<string>()),
            vector["ciphertext"]!.GetValue<string>());
    }

    private static JsonObject LoadFixture()
        => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "transit-vectors.json")))!.AsObject();
}
