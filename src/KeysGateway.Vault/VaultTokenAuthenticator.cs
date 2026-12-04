using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;
using KeysGateway.Vault.Translations;

namespace KeysGateway.Vault;

/// <summary>
/// Resolves presented tokens to principals and token scopes. The token list can be replaced without a restart
/// (<see cref="ReplaceTokens"/>), so tokens are rotated by adding the new one and removing the old one.
/// </summary>
public sealed class VaultTokenAuthenticator
{
    private readonly VaultApiOptions options;
    private volatile VaultTokenEntry[] tokens;

    /// <summary>Initializes a new instance of the <see cref="VaultTokenAuthenticator"/> class.</summary>
    /// <param name="options">The options.</param>
    public VaultTokenAuthenticator(VaultApiOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Tokens.Count > 0 && options.TokenPepper.Length < 32)
        {
            throw new ArgumentException(VaultMessages.TokenPepperTooShort.CurrentValue, nameof(options));
        }

        this.options = options;
        tokens = [.. options.Tokens];
    }

    /// <summary>Gets the number of configured tokens.</summary>
    public int TokenCount => tokens.Length;

    /// <summary>Replaces the configured tokens. Requests already authenticated finish with the old entry.</summary>
    /// <param name="entries">The new token entries.</param>
    public void ReplaceTokens(IEnumerable<VaultTokenEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        VaultTokenEntry[] next = [.. entries];
        if (next.Length > 0 && options.TokenPepper.Length < 32)
        {
            throw new ArgumentException(VaultMessages.TokenPepperTooShort.CurrentValue, nameof(entries));
        }

        tokens = next;
    }

    /// <summary>Authenticates a token. Every configured entry is compared in constant time.</summary>
    /// <param name="token">The presented token.</param>
    /// <returns>The principal and entry, or <see langword="null"/>.</returns>
    public (GatewayPrincipal Principal, VaultTokenEntry Entry)? Authenticate(string? token)
    {
        if (!VaultTokens.HasValidSyntax(token))
        {
            return null;
        }

        byte[] presented = Convert.FromHexString(VaultTokens.Hash(options.TokenPepper, token!));
        VaultTokenEntry? match = null;
        foreach (VaultTokenEntry entry in tokens)
        {
            byte[] stored;
            try
            {
                stored = Convert.FromHexString(entry.TokenHash);
            }
            catch (FormatException)
            {
                continue;
            }

            if (CryptographicOperations.FixedTimeEquals(presented, stored))
            {
                match ??= entry;
            }
        }

        return match is null ? null : (new GatewayPrincipal(match.Name, match.Namespace, match.Permissions, "vault-token"), match);
    }

    /// <summary>Returns the mounts a token may use.</summary>
    /// <param name="entry">The token entry.</param>
    /// <returns>The mounts.</returns>
    public IEnumerable<KvMount> MountsFor(VaultTokenEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return options.Mounts.Where(m => m.Namespace == entry.Namespace
            && (entry.Mounts.Count == 0 || entry.Mounts.Contains(m.Path, StringComparer.Ordinal)));
    }
}
