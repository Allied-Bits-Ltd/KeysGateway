using System.Security.Cryptography;

namespace KeysGateway;

/// <summary>
/// Encodes random 128-bit identifiers as 26 lowercase RFC 4648 base32 characters without padding.
/// </summary>
internal static class RandomId
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";

    public const int Length = 26;

    public static string New()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return Encode(bytes);
    }

    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        Span<char> chars = stackalloc char[Length];
        int buffer = 0, bits = 0, index = 0;
        foreach (byte b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                chars[index++] = Alphabet[(buffer >> (bits - 5)) & 31];
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            chars[index++] = Alphabet[(buffer << (5 - bits)) & 31];
        }

        return new string(chars[..index]);
    }

    public static bool IsValid(string? value)
    {
        if (value is null || value.Length != Length)
        {
            return false;
        }

        foreach (char c in value)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')))
            {
                return false;
            }
        }

        // The last character carries only 3 significant bits (128 = 25 * 5 + 3); the low 2 bits must be zero.
        return (Alphabet.IndexOf(value[^1], StringComparison.Ordinal) & 3) == 0;
    }
}
