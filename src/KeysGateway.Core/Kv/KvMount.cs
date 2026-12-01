namespace KeysGateway.Core.Kv;

/// <summary>
/// A configured KV v2 mount.
/// </summary>
/// <param name="Path">The mount path without leading or trailing slash, for example "secret" or "pgns/tde".</param>
/// <param name="Namespace">The gateway namespace that stores the mount's secrets.</param>
/// <param name="WritePolicy">The write policy.</param>
public sealed record KvMount(string Path, NamespaceId Namespace, KvWritePolicy WritePolicy)
{
    /// <summary>Gets the default maximum number of versions kept per secret (Vault's default is 10; 0 means 10).</summary>
    public int MaxVersions { get; init; }

    /// <summary>Gets a value indicating whether every write must carry a check-and-set value.</summary>
    public bool CasRequired { get; init; }

    /// <summary>Gets the free-text description reported by sys/mounts.</summary>
    public string Description { get; init; } = string.Empty;
}
