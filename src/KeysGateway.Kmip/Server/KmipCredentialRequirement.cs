using System.Security.Cryptography;
using System.Text;

using KeysGateway.Kmip.Translations;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// A username and password that a client must present in the KMIP request header (Authentication → Credential of type
/// Username and Password) in addition to its TLS client certificate. It is a second factor and never replaces the
/// certificate. Only HMAC-SHA-256(pepper, "kmip-credential\n" + length(username) + ":" + username + password) is stored.
/// </summary>
public sealed class KmipCredentialRequirement
{
    private const string Domain = "kmip-credential\n";

    private readonly string username;
    private readonly byte[] passwordHash;
    private readonly byte[] pepper;

    /// <summary>Initializes a new instance of the <see cref="KmipCredentialRequirement"/> class.</summary>
    /// <param name="username">The required username.</param>
    /// <param name="passwordHash">The stored hash (64 hexadecimal characters), see <see cref="Hash"/>.</param>
    /// <param name="pepper">The pepper (at least 32 bytes).</param>
    public KmipCredentialRequirement(string username, string passwordHash, byte[] pepper)
    {
        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentNullException.ThrowIfNull(passwordHash);
        ArgumentNullException.ThrowIfNull(pepper);
        if (pepper.Length < 32)
        {
            throw new ArgumentException(KmipMessages.CredentialPepperTooShort.CurrentValue, nameof(pepper));
        }

        if (passwordHash.Length != 64 || !passwordHash.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException(KmipMessages.PasswordHashFormat.CurrentValue, nameof(passwordHash));
        }

        this.username = username;
        this.passwordHash = Convert.FromHexString(passwordHash);
        this.pepper = (byte[])pepper.Clone();
    }

    /// <summary>Gets the required username (not secret; used in log messages).</summary>
    public string Username => username;

    /// <summary>Computes the stored form of a credential.</summary>
    /// <param name="pepper">The pepper.</param>
    /// <param name="username">The username.</param>
    /// <param name="password">The password.</param>
    /// <returns>Lowercase hexadecimal HMAC-SHA-256.</returns>
    public static string Hash(ReadOnlySpan<byte> pepper, string username, string password)
    {
        ArgumentNullException.ThrowIfNull(username);
        ArgumentNullException.ThrowIfNull(password);
        // Length-prefixed, so no username/password split can collide with another.
        byte[] input = Encoding.UTF8.GetBytes(Domain + username.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + username + password);
        try
        {
            return Convert.ToHexStringLower(HMACSHA256.HashData(pepper, input));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    /// <summary>Verifies a presented credential in constant time (with respect to the password).</summary>
    /// <param name="presentedUsername">The presented username.</param>
    /// <param name="presentedPassword">The presented password.</param>
    /// <returns><see langword="true"/> if both match.</returns>
    public bool Verify(string presentedUsername, string presentedPassword)
    {
        ArgumentNullException.ThrowIfNull(presentedUsername);
        ArgumentNullException.ThrowIfNull(presentedPassword);
        byte[] presented = Convert.FromHexString(Hash(pepper, presentedUsername, presentedPassword));
        return CryptographicOperations.FixedTimeEquals(presented, passwordHash)
            && string.Equals(presentedUsername, username, StringComparison.Ordinal);
    }
}
