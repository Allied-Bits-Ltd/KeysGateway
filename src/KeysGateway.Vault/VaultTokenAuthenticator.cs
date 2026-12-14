using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Vault.Translations;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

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

    /// <summary>Gets the logger for authentication outcomes (token names only, never a token or a hash).</summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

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
        Logger.LogVaultTokensReplaced(next.Length, string.Join(", ", next.Select(t => t.Name)));
    }

    /// <summary>Authenticates a token. Every configured entry is compared in constant time.</summary>
    /// <param name="token">The presented token.</param>
    /// <returns>The principal and entry, or <see langword="null"/>.</returns>
    public (GatewayPrincipal Principal, VaultTokenEntry Entry)? Authenticate(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            Logger.LogVaultTokenMissing();
            return null;
        }

        if (!VaultTokens.HasValidSyntax(token))
        {
            Logger.LogVaultTokenMalformed(VaultTokens.Prefix, VaultTokens.Prefix.Length + 43);
            return null;
        }

        byte[] presented = Convert.FromHexString(VaultTokens.Hash(options.TokenPepper, token));
        VaultTokenEntry? match = null;
        VaultTokenEntry[] current = tokens;
        foreach (VaultTokenEntry entry in current)
        {
            byte[] stored;
            try
            {
                stored = Convert.FromHexString(entry.TokenHash);
            }
            catch (FormatException)
            {
                Logger.LogVaultTokenHashUnreadable(entry.Name);
                continue;
            }

            if (CryptographicOperations.FixedTimeEquals(presented, stored))
            {
                match ??= entry;
            }
        }

        if (match is null)
        {
            Logger.LogVaultTokenUnknown(current.Length);
            return null;
        }

        if (Logger.IsEnabled(LogLevel.Debug))
        {
            Logger.LogVaultTokenAccepted(match.Name, match.Namespace.Value, match.Permissions.ToString(), match.Mounts.Count == 0 ? "*" : string.Join(", ", match.Mounts));
        }

        return (new GatewayPrincipal(match.Name, match.Namespace, match.Permissions, "vault-token"), match);
    }

    /// <summary>Returns the KV mounts a token may use.</summary>
    /// <param name="entry">The token entry.</param>
    /// <returns>The mounts.</returns>
    public IEnumerable<KvMount> MountsFor(VaultTokenEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return options.Mounts.Where(m => m.Namespace == entry.Namespace
            && (entry.Mounts.Count == 0 || entry.Mounts.Contains(m.Path, StringComparer.Ordinal)));
    }

    /// <summary>
    /// Returns the Transit mounts a token may use: those its mount list names. An empty list covers the KV mounts of the
    /// token's namespace only, so that a token made for KV (a pg_tde token with its default permissions can create
    /// objects) cannot create Transit keys, each with a KMS wrap and a material record, or rotate them.
    /// </summary>
    /// <param name="entry">The token entry.</param>
    /// <returns>The mounts.</returns>
    public IEnumerable<TransitMount> TransitMountsFor(VaultTokenEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return options.TransitMounts.Where(m => m.Namespace == entry.Namespace && entry.Mounts.Contains(m.Path, StringComparer.Ordinal));
    }
}
