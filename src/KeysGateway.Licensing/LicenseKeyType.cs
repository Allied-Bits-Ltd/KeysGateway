namespace KeysGateway.Licensing;

/// <summary>
/// The kind of a KeysGateway licence key, carried in the key's custom data.
/// </summary>
// fixed text: the justification of a code-analysis suppression, not a message
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1008:Enums should have zero value", Justification = "Zero is not a key type: a key without a valid type is refused.")]
public enum LicenseKeyType
{
    /// <summary>A key for internal use of the server by the licensee.</summary>
    InternalServer = 1,

    /// <summary>A key for a server that serves the licensee's customers.</summary>
    PublicServer = 2,
}
