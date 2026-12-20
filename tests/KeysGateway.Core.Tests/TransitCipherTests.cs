using System.Security.Cryptography;

using KeysGateway.Core.Transit;

namespace KeysGateway.Core.Tests;

/// <summary>The Transit ciphertext text format and the AES-GCM core.</summary>
public sealed class TransitCipherTests
{
    [Fact]
    public void Format_ProducesVaultPrefixAndPaddedBase64()
    {
        Assert.Equal("vault:v3:AQID", TransitCiphertext.Format(3, [1, 2, 3]));
    }

    [Fact]
    public void TryParse_RoundTrips()
    {
        byte[] p = RandomNumberGenerator.GetBytes(40);

        Assert.True(TransitCiphertext.TryParse(TransitCiphertext.Format(7, p), out int version, out byte[] payload, out TransitCiphertextError error));
        Assert.Equal(7, version);
        Assert.Equal(p, payload);
        Assert.Equal(TransitCiphertextError.None, error);
    }

    [Theory]
    [InlineData(null, TransitCiphertextError.NoPrefix)]
    [InlineData("", TransitCiphertextError.NoPrefix)]
    [InlineData("abc", TransitCiphertextError.NoPrefix)]
    [InlineData("vault:", TransitCiphertextError.NoPrefix)]
    [InlineData("vault:v0:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v01:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v-1:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:vx:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v1", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v99999999999:AAAA", TransitCiphertextError.BadVersion)]
    [InlineData("vault:v1:@@@", TransitCiphertextError.BadBase64)]
    public void TryParse_RejectsMalformed(string? text, TransitCiphertextError expected)
    {
        Assert.False(TransitCiphertext.TryParse(text, out int version, out byte[] payload, out TransitCiphertextError error));
        Assert.Equal(expected, error);
        Assert.Equal(0, version);
        Assert.Empty(payload);
    }

    [Fact]
    public void TryParse_RejectsPayloadShorterThanANonce()
    {
        string text = TransitCiphertext.Format(1, new byte[11]);

        Assert.False(TransitCiphertext.TryParse(text, out _, out _, out TransitCiphertextError error));
        Assert.Equal(TransitCiphertextError.TooShort, error);
    }

    [Theory]
    [InlineData(12)]
    [InlineData(27)]
    public void TryParse_PayloadOfANonceOrMore_IsLeftToAuthentication(int length)
    {
        Assert.True(TransitCiphertext.TryParse(TransitCiphertext.Format(1, new byte[length]), out _, out byte[] payload, out _));
        Assert.Equal(length, payload.Length);
    }

    [Theory]
    [InlineData(" ", false)]
    [InlineData("\t", false)]
    [InlineData("\r\n", true)]
    [InlineData("\n", true)]
    public void TryParse_ReadsBase64AsVaultDoes(string separator, bool accepted)
    {
        // Vault's Base64 decoder skips line breaks but no other white space.
        byte[] p = RandomNumberGenerator.GetBytes(40);
        string encoded = Convert.ToBase64String(p);
        string text = "vault:v1:" + encoded[..8] + separator + encoded[8..];

        Assert.Equal(accepted, TransitCiphertext.TryParse(text, out _, out byte[] payload, out TransitCiphertextError error));
        if (accepted)
        {
            Assert.Equal(p, payload);
        }
        else
        {
            Assert.Equal(TransitCiphertextError.BadBase64, error);
        }
    }

    [Fact]
    public void TryParse_AcceptsMaxVersion()
    {
        Assert.True(TransitCiphertext.TryParse(TransitCiphertext.Format(int.MaxValue, new byte[28]), out int version, out _, out _));
        Assert.Equal(int.MaxValue, version);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(100_000)]
    public void EncryptDecrypt_RoundTrip(int length)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] plaintext = RandomNumberGenerator.GetBytes(length);

        byte[] payload = TransitCipher.Encrypt(key, plaintext);

        Assert.Equal(TransitCipher.NonceSize + length + TransitCipher.TagSize, payload.Length);
        using KeyMaterial? decrypted = TransitCipher.Decrypt(key, payload);
        Assert.NotNull(decrypted);
        Assert.Equal(plaintext, decrypted.Span.ToArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(4097)]
    public void Decrypt_IntoKeyMaterial_RoundTripsFromASliceOfALargerBuffer(int length)
    {
        // The plaintext is decrypted straight into the pinned buffer of the returned KeyMaterial.
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] plaintext = RandomNumberGenerator.GetBytes(length);
        byte[] payload = TransitCipher.Encrypt(key, plaintext);
        byte[] framed = [0xAA, .. payload, 0xBB];

        using KeyMaterial? decrypted = TransitCipher.Decrypt(key, framed.AsMemory(1, payload.Length));

        Assert.NotNull(decrypted);
        Assert.Equal(length, decrypted.Length);
        Assert.Equal(plaintext, decrypted.Span.ToArray());
        framed[^2] ^= 0x01; // the tag
        Assert.Null(TransitCipher.Decrypt(key, framed.AsMemory(1, payload.Length)));
    }

    [Fact]
    public void Encrypt_UsesFreshNonce()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] plaintext = [1, 2, 3];

        byte[] a = TransitCipher.Encrypt(key, plaintext);
        byte[] b = TransitCipher.Encrypt(key, plaintext);

        Assert.NotEqual(a[..TransitCipher.NonceSize], b[..TransitCipher.NonceSize]);
    }

    [Fact]
    public void Decrypt_TamperedTag_ReturnsNull()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] payload = TransitCipher.Encrypt(key, [1, 2, 3]);
        payload[^1] ^= 0x01;

        Assert.Null(TransitCipher.Decrypt(key, payload));
    }

    [Fact]
    public void Decrypt_WrongKey_ReturnsNull()
    {
        byte[] payload = TransitCipher.Encrypt(RandomNumberGenerator.GetBytes(32), [1, 2, 3]);

        Assert.Null(TransitCipher.Decrypt(RandomNumberGenerator.GetBytes(32), payload));
    }

    [Fact]
    public void Decrypt_ShortPayload_ReturnsNull()
    {
        Assert.Null(TransitCipher.Decrypt(RandomNumberGenerator.GetBytes(32), new byte[27]));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(31)]
    [InlineData(64)]
    public void EncryptDecrypt_KeyNot32Bytes_Throws(int length)
    {
        byte[] key = RandomNumberGenerator.GetBytes(length);
        byte[] payload = TransitCipher.Encrypt(RandomNumberGenerator.GetBytes(32), [1, 2, 3]);

        Assert.Throws<ArgumentException>(() => TransitCipher.Encrypt(key, [1, 2, 3]));
        Assert.Throws<ArgumentException>(() => TransitCipher.Decrypt(key, payload));
    }
}
