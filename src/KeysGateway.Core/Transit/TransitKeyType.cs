namespace KeysGateway.Core.Transit;

/// <summary>
/// The Transit key types the gateway implements.
/// </summary>
public enum TransitKeyType
{
    /// <summary>No type (invalid; the default value).</summary>
    None = 0,

    /// <summary>AES-256-GCM with a random 96-bit nonce (Vault's default type).</summary>
    Aes256Gcm96 = 1,
}
