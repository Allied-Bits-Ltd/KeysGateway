namespace KeysGateway;

/// <summary>
/// The kind of a managed object, independent of the protocol that created it.
/// </summary>
public enum ManagedObjectKind
{
    /// <summary>No kind (invalid; the default value).</summary>
    None = 0,

    /// <summary>A symmetric key (KMIP Symmetric Key).</summary>
    SymmetricKey = 1,

    /// <summary>Secret data such as a password or a seed (KMIP Secret Data).</summary>
    SecretData = 2,

    /// <summary>Opaque data (KMIP Opaque Object).</summary>
    OpaqueData = 3,

    /// <summary>One version of a Vault-compatible KV secret.</summary>
    KvSecretVersion = 4,

    /// <summary>One version of a Vault-compatible Transit key: an encryption key followed by an HMAC key.</summary>
    TransitKeyVersion = 5,
}
