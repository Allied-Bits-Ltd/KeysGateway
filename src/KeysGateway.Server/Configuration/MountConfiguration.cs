namespace KeysGateway.Server.Configuration;

/// <summary>A KV v2 mount.</summary>
public sealed class MountConfiguration
{
    /// <summary>Gets or sets the mount path, for example <c>tde</c>.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Gets or sets the namespace.</summary>
    public string Namespace { get; set; } = string.Empty;

    /// <summary>Gets or sets the write policy: <c>WriteOnce</c> (default) or <c>Versioned</c>.</summary>
    public string WritePolicy { get; set; } = "WriteOnce";

    /// <summary>Gets or sets the maximum number of versions (0 = 10).</summary>
    public int MaxVersions { get; set; }

    /// <summary>Gets or sets a value indicating whether check-and-set is required.</summary>
    public bool CasRequired { get; set; }
}
