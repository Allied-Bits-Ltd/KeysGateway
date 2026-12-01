namespace KeysGateway.Server.Health;

/// <summary>One readiness check.</summary>
/// <param name="Name">The check, for example <c>namespace-1</c> (opaque; the log maps it to the component).</param>
/// <param name="Status"><c>Healthy</c> or <c>Unhealthy</c>.</param>
internal sealed record ReadinessCheck(string Name, string Status);
