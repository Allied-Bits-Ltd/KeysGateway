using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;

namespace KeysGateway.Vault;

/// <summary>
/// An access token: its keyed hash, namespace, permissions and the mounts it may use.
/// </summary>
public sealed class VaultTokenEntry
{
    /// <summary>Gets or sets the token name, used as the principal identifier in audit records.</summary>
    public required string Name { get; set; }

    /// <summary>Gets or sets the token hash: lowercase hexadecimal HMAC-SHA-256(pepper, token).</summary>
    public required string TokenHash { get; set; }

    /// <summary>Gets or sets the namespace.</summary>
    public required NamespaceId Namespace { get; set; }

    /// <summary>Gets or sets the permissions.</summary>
    public GatewayPermissions Permissions { get; set; } = GatewayPermissions.DatabaseClient;

    /// <summary>Gets the mount paths the token may use; empty means every mount of its namespace.</summary>
    public IList<string> Mounts { get; } = [];
}
