namespace KeysGateway.Core.Transit;

/// <summary>
/// The outcome of looking up a key type name.
/// </summary>
public enum TransitKeyTypeLookup
{
    /// <summary>The gateway implements the type.</summary>
    Supported,

    /// <summary>A type that Vault has but the gateway does not implement.</summary>
    KnownUnsupported,

    /// <summary>Not a key type name.</summary>
    Unknown,
}
