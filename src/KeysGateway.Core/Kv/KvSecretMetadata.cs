namespace KeysGateway.Core.Kv;

/// <summary>
/// The metadata of a KV secret (Vault <c>metadata/</c> endpoint).
/// </summary>
public sealed record KvSecretMetadata
{
    /// <summary>Gets the secret path within the mount.</summary>
    public required string Path { get; init; }

    /// <summary>Gets the current (latest) version number, or 0.</summary>
    public int CurrentVersion { get; init; }

    /// <summary>Gets the oldest version still kept.</summary>
    public int OldestVersion { get; init; }

    /// <summary>Gets the per-secret maximum number of versions (0 = mount default).</summary>
    public int MaxVersions { get; init; }

    /// <summary>Gets a value indicating whether check-and-set is required for this secret.</summary>
    public bool CasRequired { get; init; }

    /// <summary>Gets when the secret was created.</summary>
    public DateTimeOffset Created { get; init; }

    /// <summary>Gets when the secret was last updated.</summary>
    public DateTimeOffset Updated { get; init; }

    /// <summary>Gets the custom metadata.</summary>
    public IReadOnlyDictionary<string, string>? CustomMetadata { get; init; }

    /// <summary>Gets the kept versions, in ascending order.</summary>
    public IReadOnlyList<KvVersionMetadata> Versions { get; init; } = [];
}
