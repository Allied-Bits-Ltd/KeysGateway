namespace KeysGateway.Core.Kv;

/// <summary>
/// How a KV mount treats writes to an existing secret.
/// </summary>
public enum KvWritePolicy
{
    /// <summary>No policy (invalid default).</summary>
    None = 0,

    /// <summary>
    /// A secret can be written once: a write to a path whose latest version exists and is not destroyed fails with a
    /// check-and-set error. Suited to database encryption keys (pg_tde), which must never change.
    /// </summary>
    WriteOnce,

    /// <summary>Standard KV v2 semantics: every write creates a new version; old versions stay readable.</summary>
    Versioned,
}
