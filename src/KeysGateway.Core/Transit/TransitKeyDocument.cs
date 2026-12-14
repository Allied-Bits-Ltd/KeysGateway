namespace KeysGateway.Core.Transit;

/// <summary>
/// The persisted document of a Transit key (one generation): its settings and its version list.
/// </summary>
internal sealed record TransitKeyDocument
{
    public int Format { get; init; } = 1;

    public long Revision { get; init; }

    public required string Mount { get; init; }

    public required string Name { get; init; }

    public int Generation { get; init; }

    // The key type name, see TransitKeyTypes.
    public required string Type { get; init; }

    public bool Derived { get; init; }

    public bool ConvergentEncryption { get; init; }

    // Zero unless the key uses convergent encryption.
    public int ConvergentVersion { get; init; }

    // Empty or "hkdf_sha256".
    public string Kdf { get; init; } = string.Empty;

    // Exportable and AllowPlaintextBackup never go back to false.
    public bool Exportable { get; init; }

    public bool AllowPlaintextBackup { get; init; }

    public bool DeletionAllowed { get; init; }

    public long AutoRotatePeriodSeconds { get; init; }

    public int MinDecryptionVersion { get; init; } = 1;

    // Zero means the latest version.
    public int MinEncryptionVersion { get; init; }

    public int MinAvailableVersion { get; init; }

    public int LatestVersion { get; init; }

    // The generation has ended.
    public bool Deleted { get; init; }

    public DateTimeOffset Created { get; init; }

    public DateTimeOffset Updated { get; init; }

    public IReadOnlyList<TransitStoredVersion> Versions { get; init; } = [];
}
