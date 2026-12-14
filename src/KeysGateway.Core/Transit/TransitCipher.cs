using System.Security.Cryptography;

using KeysGateway.Core.Translations;

namespace KeysGateway.Core.Transit;

/// <summary>AES-256-GCM with a random 12-byte nonce and no associated data. The payload is nonce, ciphertext, tag.</summary>
internal static class TransitCipher
{
    /// <summary>The nonce length in bytes.</summary>
    public const int NonceSize = 12;

    /// <summary>The authentication tag length in bytes.</summary>
    public const int TagSize = 16;

    /// <summary>The key length in bytes (AES-256).</summary>
    public const int KeySize = 32;

    /// <summary>Encrypts with a fresh random nonce.</summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="plaintext">The data to protect.</param>
    /// <returns>The nonce, ciphertext and tag.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext)
    {
        CheckKey(key);
        byte[] payload = new byte[NonceSize + plaintext.Length + TagSize];
        Span<byte> nonce = payload.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using AesGcm aes = new(key, TagSize);
        aes.Encrypt(nonce, plaintext, payload.AsSpan(NonceSize, plaintext.Length), payload.AsSpan(NonceSize + plaintext.Length, TagSize));
        return payload;
    }

    /// <summary>Decrypts and verifies a payload.</summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="payload">The nonce, ciphertext and tag.</param>
    /// <returns>The plaintext, or <see langword="null"/> when authentication fails or the payload is too short.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    public static KeyMaterial? Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> payload)
    {
        CheckKey(key);
        if (payload.Length < NonceSize + TagSize)
        {
            return null;
        }

        int length = payload.Length - NonceSize - TagSize;
        byte[] plain = new byte[length];
        try
        {
            using AesGcm aes = new(key, TagSize);
            aes.Decrypt(payload[..NonceSize], payload.Slice(NonceSize, length), payload[^TagSize..], plain);
            return KeyMaterial.CopyFrom(plain);
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    // AesGcm accepts 16- and 24-byte keys too; a shorter key would silently give AES-128 or AES-192.
    private static void CheckKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException(CoreMessages.TransitCipherKeyLengthInvalid.CurrentValue, nameof(key));
        }
    }
}
