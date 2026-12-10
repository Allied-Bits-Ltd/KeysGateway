using KeysGateway.Core.Objects;

namespace KeysGateway.Server.Health;

/// <summary>Registers the readiness checks with the host.</summary>
internal static class ReadinessHosting
{
    /// <summary>
    /// Registers the <see cref="ReadinessMonitor"/> as a singleton and a hosted service. It runs whether or not the health
    /// endpoints are served: its checks also keep the key protectors safe (an Azure RSA KEK that has become unusable
    /// stops local wraps, and a rotated KEK is picked up), so a KMIP-only server needs them as much as one with probes.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <param name="registry">The namespaces to check.</param>
    /// <param name="interval">How often the checks run.</param>
    public static void AddReadinessChecks(IServiceCollection services, NamespaceRegistry registry, TimeSpan interval)
    {
        services.AddSingleton(sp => new ReadinessMonitor(registry, interval, TimeProvider.System, sp.GetRequiredService<ILogger<ReadinessMonitor>>()));
        services.AddHostedService(sp => sp.GetRequiredService<ReadinessMonitor>());
    }
}
