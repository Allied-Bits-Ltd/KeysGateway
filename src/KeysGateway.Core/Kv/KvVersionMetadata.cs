namespace KeysGateway.Core.Kv;

/// <summary>
/// The metadata of one version of a KV secret.
/// </summary>
/// <param name="Version">The version number, starting at 1.</param>
/// <param name="Created">When the version was written.</param>
/// <param name="DeletionTime">When the version was soft-deleted, if it was.</param>
/// <param name="Destroyed">Whether the version was destroyed (its data is gone).</param>
public sealed record KvVersionMetadata(int Version, DateTimeOffset Created, DateTimeOffset? DeletionTime, bool Destroyed);
