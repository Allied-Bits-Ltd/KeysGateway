namespace KeysGateway.Health;

/// <summary>
/// The result of a backend health check. Descriptions and problems never contain secrets.
/// </summary>
/// <param name="Status">The status.</param>
/// <param name="Component">The component, for example "aws-kms:alias/keysgateway-kek".</param>
/// <param name="Problems">Human-readable problems; empty when healthy.</param>
public sealed record BackendHealth(BackendHealthStatus Status, string Component, IReadOnlyList<string> Problems);
