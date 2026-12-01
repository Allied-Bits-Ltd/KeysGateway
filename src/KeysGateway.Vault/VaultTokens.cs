using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;

namespace KeysGateway.Vault;

/// <summary>
/// Creates and verifies gateway access tokens: <c>kgt.</c> followed by 43 base64url characters (256 random bits).
/// Only HMAC-SHA-256(pepper, token) is ever stored.
/// </summary>
public static class VaultTokens
{
    /// <summary>The token prefix.</summary>
    public const string Prefix = "kgt.";

    /// <summary>Creates a new random token.</summary>
    /// <returns>The token. Show it once; store only its hash.</returns>
    public static string Create()
    {
        Span<byte> bytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Prefix + Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Computes the stored hash of a token.</summary>
    /// <param name="pepper">The pepper.</param>
    /// <param name="token">The token.</param>
    /// <returns>Lowercase hexadecimal HMAC-SHA-256.</returns>
    public static string Hash(ReadOnlySpan<byte> pepper, string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return Convert.ToHexStringLower(HMACSHA256.HashData(pepper, Encoding.UTF8.GetBytes(token)));
    }

    /// <summary>Checks the token syntax without revealing anything about configured tokens.</summary>
    /// <param name="token">The presented token.</param>
    /// <returns><see langword="true"/> if the syntax is valid.</returns>
    public static bool HasValidSyntax(string? token)
    {
        if (token is null || token.Length != Prefix.Length + 43 || !token.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in token.AsSpan(Prefix.Length))
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }
}
