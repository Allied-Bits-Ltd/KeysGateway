namespace KeysGateway.Health;

/// <summary>
/// The health of a backend component.
/// </summary>
public enum BackendHealthStatus
{
    /// <summary>Not checked (default).</summary>
    Unknown = 0,

    /// <summary>Reachable and correctly configured.</summary>
    Healthy,

    /// <summary>Temporarily unreachable or throttled; may recover by itself.</summary>
    Degraded,

    /// <summary>
    /// Reachable but unsafe: for example the key-encryption key is disabled or pending deletion, or the vault allows
    /// purging. Production mode refuses to start in this state ("KEK safety").
    /// </summary>
    Unsafe,
}
