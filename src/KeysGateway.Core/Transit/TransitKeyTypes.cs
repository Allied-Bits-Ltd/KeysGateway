namespace KeysGateway.Core.Transit;

/// <summary>
/// The names of Transit key types, as clients write them.
/// </summary>
public static class TransitKeyTypes
{
    /// <summary>The name of <see cref="TransitKeyType.Aes256Gcm96"/>.</summary>
    public const string Aes256Gcm96 = "aes256-gcm96"; // fixed text: Vault-compatible key type name

    // Type names that Vault accepts but the gateway does not implement; they are refused as unsupported, not as unknown.
    private static readonly HashSet<string> KnownUnsupported = new(StringComparer.Ordinal)
    {
        "aes128-gcm96",
        "chacha20-poly1305",
        "ed25519",
        "ecdsa-p256",
        "ecdsa-p384",
        "ecdsa-p521",
        "rsa-2048",
        "rsa-3072",
        "rsa-4096",
        "hmac",
        "managed_key",
    };

    /// <summary>Gets the name of a key type.</summary>
    /// <param name="t">The key type.</param>
    /// <returns>The name.</returns>
    public static string Name(TransitKeyType t) => t switch
    {
        TransitKeyType.Aes256Gcm96 => Aes256Gcm96,
        _ => throw new ArgumentOutOfRangeException(nameof(t)),
    };

    /// <summary>Looks up a key type name (exact, case-sensitive); null or empty means the default type.</summary>
    /// <param name="name">The name as the client sent it.</param>
    /// <returns>Whether the name is supported, known but unsupported, or unknown.</returns>
    public static TransitKeyTypeLookup Lookup(string? name) => Lookup(name, out _);

    /// <summary>Looks up a key type name (exact, case-sensitive); null or empty means the default type.</summary>
    /// <param name="name">The name as the client sent it.</param>
    /// <param name="type">The key type when the result is <see cref="TransitKeyTypeLookup.Supported"/>.</param>
    /// <returns>Whether the name is supported, known but unsupported, or unknown.</returns>
    public static TransitKeyTypeLookup Lookup(string? name, out TransitKeyType type)
    {
        type = default;
        if (string.IsNullOrEmpty(name) || string.Equals(name, Aes256Gcm96, StringComparison.Ordinal))
        {
            type = TransitKeyType.Aes256Gcm96;
            return TransitKeyTypeLookup.Supported;
        }

        return KnownUnsupported.Contains(name) ? TransitKeyTypeLookup.KnownUnsupported : TransitKeyTypeLookup.Unknown;
    }
}
