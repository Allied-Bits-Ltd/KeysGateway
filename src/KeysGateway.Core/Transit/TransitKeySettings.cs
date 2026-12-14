namespace KeysGateway.Core.Transit;

/// <summary>
/// The settings a client gives when it creates a Transit key. Values the gateway does not implement are refused, never
/// stored.
/// </summary>
public sealed record TransitKeySettings
{
    /// <summary>Gets the key type name, or <see langword="null"/> or empty for the default (<c>aes256-gcm96</c>).</summary>
    public string? Type { get; init; }

    /// <summary>Gets a value indicating whether the key derives a key per context (not supported yet).</summary>
    public bool Derived { get; init; }

    /// <summary>Gets a value indicating whether the key uses convergent encryption (not supported yet).</summary>
    public bool ConvergentEncryption { get; init; }

    /// <summary>Gets a value indicating whether the key may be exported (not supported yet).</summary>
    public bool Exportable { get; init; }

    /// <summary>Gets a value indicating whether a plaintext backup of the key is allowed (not supported yet).</summary>
    public bool AllowPlaintextBackup { get; init; }

    /// <summary>Gets the automatic rotation period in seconds; only 0 (off) is supported.</summary>
    public long AutoRotatePeriodSeconds { get; init; }
}
