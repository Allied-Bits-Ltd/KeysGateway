using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;

namespace KeysGateway.Vault;

/// <summary>
/// Settings of the Vault-compatible API.
/// </summary>
public sealed class VaultApiOptions
{
    /// <summary>Gets the KV v2 mounts.</summary>
    public IList<KvMount> Mounts { get; } = [];

    /// <summary>Gets the Transit mounts.</summary>
    public IList<TransitMount> TransitMounts { get; } = [];

    /// <summary>Gets the access tokens (stored only as keyed hashes).</summary>
    public IList<VaultTokenEntry> Tokens { get; } = [];

    /// <summary>
    /// Gets or sets the token pepper: the secret HMAC key under which token hashes are computed. It must be at least
    /// 32 bytes and kept out of the configuration file (environment variable or secret store).
    /// </summary>
#pragma warning disable CA1819 // A key is naturally a byte array; it is set once at startup.
    public byte[] TokenPepper { get; set; } = [];
#pragma warning restore CA1819

    /// <summary>Gets or sets the maximum request body size in bytes (default 1 MiB).</summary>
    public int MaxRequestBodySize { get; set; } = 1024 * 1024;
}
