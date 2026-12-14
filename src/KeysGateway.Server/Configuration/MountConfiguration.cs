namespace KeysGateway.Server.Configuration;

/// <summary>A Vault-compatible mount: a KV v2 mount or a Transit mount.</summary>
public sealed class MountConfiguration
{
    /// <summary>The mount type of a KV v2 mount.</summary>
    public const string KvType = "Kv";

    /// <summary>The mount type of a Transit mount.</summary>
    public const string TransitType = "Transit";

    /// <summary>Gets or sets the mount type: <c>Kv</c> (default) or <c>Transit</c>.</summary>
    public string Type { get; set; } = KvType;

    /// <summary>Gets or sets the free-text description that <c>sys/mounts</c> reports.</summary>
    public string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets the mount path, for example <c>tde</c>.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Gets or sets the namespace.</summary>
    public string Namespace { get; set; } = string.Empty;

    /// <summary>The write policy of a KV mount that sets none.</summary>
    public const string DefaultWritePolicy = "WriteOnce";

    /// <summary>
    /// Gets or sets the write policy: <c>WriteOnce</c> (the default, when <see langword="null"/>) or <c>Versioned</c>.
    /// Not for Transit mounts.
    /// </summary>
    public string? WritePolicy { get; set; }

    /// <summary>Gets or sets the maximum number of versions (0 = 10). Not for Transit mounts.</summary>
    public int MaxVersions { get; set; }

    /// <summary>Gets or sets a value indicating whether check-and-set is required. Not for Transit mounts.</summary>
    public bool CasRequired { get; set; }
}
