namespace KeysGateway.Core.Admin;

/// <summary>One finding of the offline consistency check. It never contains key material, secret values or names.</summary>
/// <param name="Severity">The severity.</param>
/// <param name="Code">A stable machine-readable code, such as <c>MATERIAL_MISSING</c>.</param>
/// <param name="Subject">The metadata key or material record identifier concerned.</param>
/// <param name="Message">A human-readable description.</param>
public sealed record ConsistencyFinding(FindingSeverity Severity, string Code, string Subject, string Message);
