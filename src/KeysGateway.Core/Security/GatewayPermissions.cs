namespace KeysGateway.Core.Security;

/// <summary>
/// Permissions a principal may hold within its namespace. Everything not granted is denied.
/// </summary>
[Flags]
public enum GatewayPermissions
{
    /// <summary>No permissions.</summary>
    None = 0,

    /// <summary>Read key material (KMIP Get, Vault read).</summary>
    Read = 1 << 0,

    /// <summary>Read metadata and attributes (KMIP Get Attributes, Vault metadata).</summary>
    ReadMetadata = 1 << 1,

    /// <summary>Find objects (KMIP Locate, Vault list).</summary>
    Locate = 1 << 2,

    /// <summary>Create or register objects (KMIP Register/Create, Vault write).</summary>
    Create = 1 << 3,

    /// <summary>Modify attributes.</summary>
    ModifyAttributes = 1 << 4,

    /// <summary>Lifecycle transitions other than Destroy (Activate, Revoke).</summary>
    Lifecycle = 1 << 5,

    /// <summary>Destroy objects.</summary>
    Destroy = 1 << 6,

    /// <summary>Administrative operations.</summary>
    Admin = 1 << 7,

    /// <summary>Encrypt data with a Transit key (Vault Transit encrypt, rewrap, datakey).</summary>
    Encrypt = 1 << 8,

    /// <summary>Decrypt data with a Transit key (Vault Transit decrypt, rewrap).</summary>
    Decrypt = 1 << 9,

    /// <summary>The typical permissions of a database encryption client such as pg_tde: read, metadata, locate, create.</summary>
    DatabaseClient = Read | ReadMetadata | Locate | Create,

    /// <summary>The typical permissions of a Transit client: encrypt, decrypt and read key metadata.</summary>
    TransitClient = Encrypt | Decrypt | ReadMetadata,
}
