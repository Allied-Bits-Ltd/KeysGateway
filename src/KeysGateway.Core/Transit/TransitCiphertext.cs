using System.Globalization;

namespace KeysGateway.Core.Transit;

/// <summary>The Transit ciphertext text format: <c>vault:v&lt;N&gt;:</c> followed by the Base64 of nonce, ciphertext and tag.</summary>
public static class TransitCiphertext
{
    private const string Prefix = "vault:v";

    /// <summary>Writes a ciphertext string.</summary>
    /// <param name="version">The key version, at least 1.</param>
    /// <param name="payload">The nonce, ciphertext and tag.</param>
    /// <returns>The ciphertext text.</returns>
    public static string Format(int version, ReadOnlySpan<byte> payload)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(version, 1);
        return string.Create(CultureInfo.InvariantCulture, $"{Prefix}{version}:{Convert.ToBase64String(payload)}");
    }

    /// <summary>Reads a ciphertext string. Never throws, whatever the input.</summary>
    /// <param name="text">The text to read.</param>
    /// <param name="version">Receives the key version, or 0.</param>
    /// <param name="payload">Receives the nonce, ciphertext and tag, or an empty array.</param>
    /// <param name="error">Receives the reason when the text is refused.</param>
    /// <returns><see langword="true"/> when the text is well formed.</returns>
    public static bool TryParse(string? text, out int version, out byte[] payload, out TransitCiphertextError error)
    {
        version = 0;
        payload = [];
        if (text is null || !text.StartsWith(Prefix, StringComparison.Ordinal))
        {
            error = TransitCiphertextError.NoPrefix;
            return false;
        }

        int colon = text.IndexOf(':', Prefix.Length);
        if (colon < 0)
        {
            error = TransitCiphertextError.BadVersion;
            return false;
        }

        ReadOnlySpan<char> digits = text.AsSpan(Prefix.Length, colon - Prefix.Length);
        if (digits.IsEmpty || digits[0] == '0' || !IsAllAsciiDigits(digits)
            || !int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed))
        {
            error = TransitCiphertextError.BadVersion;
            return false;
        }

        // Base64 as Vault reads it: line breaks are skipped, other white space is an error.
        if (!TransitBase64.TryDecode(text.AsSpan(colon + 1), out byte[] decoded))
        {
            error = TransitCiphertextError.BadBase64;
            return false;
        }

        // As Vault: shorter than a nonce is a length error; a nonce without a whole tag fails authentication later.
        if (decoded.Length < TransitCipher.NonceSize)
        {
            error = TransitCiphertextError.TooShort;
            return false;
        }

        version = parsed;
        payload = decoded;
        error = TransitCiphertextError.None;
        return true;
    }

    private static bool IsAllAsciiDigits(ReadOnlySpan<char> text)
    {
        foreach (char c in text)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }
}
