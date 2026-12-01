namespace KeysGateway.Core.Objects;

/// <summary>
/// A revocation (KMIP Revoke).
/// </summary>
/// <param name="Compromise">Whether the reason is a key or CA compromise (moves the object to Compromised).</param>
/// <param name="ReasonCode">The protocol's reason code, stored for reporting.</param>
/// <param name="Message">An optional revocation message.</param>
/// <param name="CompromiseOccurrenceDate">For a compromise: when it occurred; defaults to the object's creation date.</param>
public sealed record RevocationRequest(bool Compromise, int ReasonCode, string? Message, DateTimeOffset? CompromiseOccurrenceDate);
