namespace KeysGateway.Server.Configuration;

/// <summary>
/// The gateway configuration, bound from the <c>KeysGateway</c> section. Secrets are never stored here:
/// certificates and keys are referenced by path, and the token pepper comes from an environment variable.
/// </summary>
public sealed class GatewayConfiguration
{
    /// <summary>The configuration section name.</summary>
    public const string SectionName = "KeysGateway";

    /// <summary>Gets or sets the mode: <c>Development</c> or <c>Production</c>. Production refuses insecure settings.</summary>
    public string Mode { get; set; } = "Production";

    /// <summary>Gets the metadata stores by name.</summary>
    public Dictionary<string, MetadataStoreConfiguration> MetadataStores { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the backends (material store plus key protector) by name.</summary>
    public Dictionary<string, BackendConfiguration> Backends { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the namespaces by identifier.</summary>
    public Dictionary<string, NamespaceConfiguration> Namespaces { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets or sets the KMIP endpoint settings.</summary>
    public KmipConfiguration Kmip { get; set; } = new();

    /// <summary>Gets or sets the Vault endpoint settings.</summary>
    public VaultConfiguration Vault { get; set; } = new();

    /// <summary>Gets or sets how often interrupted registrations are reconciled (default 5 minutes).</summary>
    public TimeSpan ReconcileInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Gets or sets the per-principal rate limit.</summary>
    public RateLimitConfiguration RateLimit { get; set; } = new();

    /// <summary>Gets or sets the health endpoints.</summary>
    public HealthConfiguration Health { get; set; } = new();

    /// <summary>Gets or sets caching.</summary>
    public CacheConfiguration Cache { get; set; } = new();

    /// <summary>Gets or sets the language of the gateway's messages.</summary>
    public LocalizationConfiguration Localization { get; set; } = new();

    /// <summary>Gets or sets the licence key file.</summary>
    public LicenseConfiguration License { get; set; } = new();

    /// <summary>Gets a value indicating whether the gateway runs in Production mode.</summary>
    public bool IsProduction => !string.Equals(Mode, "Development", StringComparison.OrdinalIgnoreCase);
}
