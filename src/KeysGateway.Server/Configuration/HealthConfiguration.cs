namespace KeysGateway.Server.Configuration;

/// <summary>
/// The health endpoints <c>/health/live</c> and <c>/health/ready</c> (<c>KeysGateway:Health</c>). They are served on the
/// Vault endpoint and, if <see cref="Url"/> is set, on a separate plain-HTTP endpoint for orchestrator probes. They
/// return statuses only, no secrets or configuration details.
/// </summary>
public sealed class HealthConfiguration
{
    /// <summary>Gets or sets a value indicating whether the endpoints are served.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets an extra plain-HTTP endpoint for the health probes only, for example <c>http://0.0.0.0:8081</c>; bind it
    /// to a network only the orchestrator reaches. Leave empty to serve them on the Vault endpoint only.
    /// </summary>
    public string? Url { get; set; }

    /// <summary>
    /// Gets or sets how often the readiness checks run (each costs one KEK unwrap per namespace). They run whether or not
    /// the endpoints are served.
    /// </summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(30);
}
