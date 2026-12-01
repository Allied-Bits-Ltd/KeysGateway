namespace KeysGateway.Core.Admin;

/// <summary>A record or item the rebuild could not take over as is.</summary>
/// <param name="Subject">The material record identifier, object identifier or KV path concerned.</param>
/// <param name="Reason">What happened.</param>
public sealed record RebuildIssue(string Subject, string Reason);
