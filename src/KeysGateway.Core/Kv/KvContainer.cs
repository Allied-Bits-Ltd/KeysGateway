namespace KeysGateway.Core.Kv;

/// <summary>
/// The persisted container document of a KV path (one generation).
/// </summary>
internal sealed record KvContainer
{
    public int Format { get; init; } = 1;

    public long Revision { get; init; }

    public required string Mount { get; init; }

    public required string Path { get; init; }

    public int Generation { get; init; }

    public int CurrentVersion { get; init; }

    public int MaxVersions { get; init; }

    public bool CasRequired { get; init; }

    public bool MetadataDeleted { get; init; }

    public DateTimeOffset Created { get; init; }

    public DateTimeOffset Updated { get; init; }

    public IReadOnlyDictionary<string, string>? CustomMetadata { get; init; }

    public IReadOnlyList<KvStoredVersion> Versions { get; init; } = [];

    /// <summary>
    /// Gets the versions dropped by <c>max_versions</c> whose material is still being retired under the namespace's destroy
    /// policy. They are no longer part of the secret (no API shows or reads them) and leave this list once their deletion
    /// has been requested.
    /// </summary>
    public IReadOnlyList<KvStoredVersion> Trimmed { get; init; } = [];
}
