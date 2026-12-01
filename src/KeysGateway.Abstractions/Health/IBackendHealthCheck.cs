namespace KeysGateway.Health;

/// <summary>
/// Implemented by material stores and key protectors that can verify their configuration and reachability.
/// </summary>
public interface IBackendHealthCheck
{
    /// <summary>Checks the component. Must not throw for remote failures; report them as <see cref="BackendHealthStatus.Degraded"/>.</summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The health.</returns>
    Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken);
}
