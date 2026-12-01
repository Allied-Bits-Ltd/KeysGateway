namespace KeysGateway.Server.Configuration;

/// <summary>A namespace.</summary>
public sealed class NamespaceConfiguration
{
    /// <summary>Gets or sets the backend name.</summary>
    public string Backend { get; set; } = string.Empty;

    /// <summary>Gets or sets the metadata store name.</summary>
    public string MetadataStore { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether destruction is allowed (default false).</summary>
    public bool AllowDestroy { get; set; }

    /// <summary>Gets or sets what happens to the material of destroyed objects (default Grace, 30 days).</summary>
    public DestroyPolicyConfiguration DestroyPolicy { get; set; } = new();

    /// <summary>
    /// Gets or sets the expected root-key check value (32 lowercase hexadecimal characters), or <see langword="null"/>.
    /// The gateway logs the value while it is not set; once set, a replaced or missing root key document makes the
    /// namespace refuse to serve.
    /// </summary>
    public string? RootKeyCheck { get; set; }

    /// <summary>Gets or sets a value indicating whether Get works on Deactivated/Compromised objects (default true).</summary>
    public bool AllowGetWhenDeactivated { get; set; } = true;
}
