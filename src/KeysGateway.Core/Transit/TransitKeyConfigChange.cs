namespace KeysGateway.Core.Transit;

/// <summary>
/// A change to a Transit key's settings (Vault <c>keys/&lt;name&gt;/config</c>). A <see langword="null"/> property
/// leaves the setting as it is.
/// </summary>
public sealed record TransitKeyConfigChange
{
    /// <summary>Gets the new minimum version that may be decrypted; 0 counts as 1.</summary>
    public int? MinDecryptionVersion { get; init; }

    /// <summary>Gets the new minimum version that may be used to encrypt; 0 means the latest version.</summary>
    public int? MinEncryptionVersion { get; init; }

    /// <summary>Gets whether the key may be deleted.</summary>
    public bool? DeletionAllowed { get; init; }

    /// <summary>Gets whether the key may be exported (only <see langword="false"/> is supported).</summary>
    public bool? Exportable { get; init; }

    /// <summary>Gets whether a plaintext backup is allowed (only <see langword="false"/> is supported).</summary>
    public bool? AllowPlaintextBackup { get; init; }

    /// <summary>Gets the automatic rotation period in seconds (only 0 is supported).</summary>
    public long? AutoRotatePeriodSeconds { get; init; }
}
