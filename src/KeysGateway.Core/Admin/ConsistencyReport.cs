namespace KeysGateway.Core.Admin;

/// <summary>The result of the offline consistency check of one namespace.</summary>
public sealed record ConsistencyReport
{
    /// <summary>Gets the namespace.</summary>
    public required NamespaceId Namespace { get; init; }

    /// <summary>Gets a value indicating whether material records were decrypted and verified (<c>--deep</c>).</summary>
    public bool Deep { get; init; }

    /// <summary>Gets the number of managed-object documents, by status name.</summary>
    public IReadOnlyDictionary<string, int> Objects { get; init; } = new Dictionary<string, int>(StringComparer.Ordinal);

    /// <summary>Gets the number of objects marked Recovered by a metadata rebuild.</summary>
    public int RecoveredObjects { get; init; }

    /// <summary>Gets the number of name index entries.</summary>
    public int NameEntries { get; init; }

    /// <summary>Gets the number of KV containers.</summary>
    public int KvContainers { get; init; }

    /// <summary>Gets the number of KV versions across all containers.</summary>
    public int KvVersions { get; init; }

    /// <summary>Gets the number of Transit key documents (one per key generation, deleted ones included).</summary>
    public int TransitKeys { get; init; }

    /// <summary>Gets the number of Transit key versions across all key documents.</summary>
    public int TransitVersions { get; init; }

    /// <summary>Gets the number of material records listed in the material store.</summary>
    public int MaterialRecords { get; init; }

    /// <summary>Gets the number of material records decrypted and verified (deep check only).</summary>
    public int MaterialVerified { get; init; }

    /// <summary>Gets the findings, errors first.</summary>
    public IReadOnlyList<ConsistencyFinding> Findings { get; init; } = [];

    /// <summary>
    /// Gets the root-key check value of the namespace (for <c>Namespaces:&lt;id&gt;:RootKeyCheck</c>), or
    /// <see langword="null"/> if the root key could not be loaded.
    /// </summary>
    public string? RootKeyCheck { get; init; }

    /// <summary>Gets the number of error findings.</summary>
    public int Errors => Findings.Count(f => f.Severity == FindingSeverity.Error);

    /// <summary>Gets the number of warning findings.</summary>
    public int Warnings => Findings.Count(f => f.Severity == FindingSeverity.Warning);
}
