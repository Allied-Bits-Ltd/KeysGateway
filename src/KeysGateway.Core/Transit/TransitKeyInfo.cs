namespace KeysGateway.Core.Transit;

/// <summary>
/// What a client may know about a Transit key (Vault <c>GET keys/&lt;name&gt;</c>). It holds no key material.
/// </summary>
/// <param name="Name">The key name.</param>
/// <param name="Type">The key type name, for example <c>aes256-gcm96</c>.</param>
/// <param name="Versions">The key's versions with their creation times, in ascending order.</param>
/// <param name="LatestVersion">The latest version.</param>
/// <param name="MinDecryptionVersion">The minimum version that may be decrypted.</param>
/// <param name="MinEncryptionVersion">The minimum version that may be used to encrypt; 0 means the latest.</param>
/// <param name="MinAvailableVersion">The oldest version whose material is kept; 0 until versions are trimmed.</param>
/// <param name="DeletionAllowed">Whether the key may be deleted.</param>
/// <param name="Derived">Whether the key derives a key per context.</param>
/// <param name="Exportable">Whether the key may be exported.</param>
/// <param name="AllowPlaintextBackup">Whether a plaintext backup is allowed.</param>
/// <param name="ConvergentEncryption">Whether the key uses convergent encryption.</param>
/// <param name="ConvergentVersion">The convergent encryption version, 0 unless convergent.</param>
/// <param name="Kdf">The key derivation function of a derived key, or empty.</param>
/// <param name="AutoRotatePeriodSeconds">The automatic rotation period in seconds, 0 for off.</param>
public sealed record TransitKeyInfo(
    string Name,
    string Type,
    IReadOnlyList<(int Version, DateTimeOffset Created)> Versions,
    int LatestVersion,
    int MinDecryptionVersion,
    int MinEncryptionVersion,
    int MinAvailableVersion,
    bool DeletionAllowed,
    bool Derived,
    bool Exportable,
    bool AllowPlaintextBackup,
    bool ConvergentEncryption,
    int ConvergentVersion,
    string Kdf,
    long AutoRotatePeriodSeconds);
