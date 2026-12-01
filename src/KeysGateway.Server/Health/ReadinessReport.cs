namespace KeysGateway.Server.Health;

/// <summary>The readiness result served by <c>/health/ready</c>.</summary>
/// <param name="Status"><c>Healthy</c>, <c>Unhealthy</c>, or <c>Unknown</c> before the first check.</param>
/// <param name="Checked">When the checks last ran.</param>
/// <param name="Checks">The individual checks.</param>
internal sealed record ReadinessReport(string Status, DateTimeOffset? Checked, IReadOnlyList<ReadinessCheck> Checks);
