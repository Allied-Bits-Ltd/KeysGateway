namespace KeysGateway.Backends.Azure;

/// <summary>
/// Options for <see cref="AzureKeyVaultSecretsMaterialStore"/>.
/// </summary>
/// <remarks>Contains no credentials: the caller supplies an <see cref="global::Azure.Core.TokenCredential"/>.</remarks>
public sealed class AzureKeyVaultSecretsStoreOptions
{
    /// <summary>The longest allowed <see cref="Prefix"/>: 127 (Key Vault limit) - 63 (namespace) - 26 (record id) - 2 separators.</summary>
    public const int MaxPrefixLength = 36;

    /// <summary>Gets the vault URI, for example <c>https://my-vault.vault.azure.net/</c>.</summary>
    public required Uri VaultUri { get; init; }

    /// <summary>
    /// Gets the secret-name prefix: 1 to <see cref="MaxPrefixLength"/> ASCII letters or digits. Secrets are named
    /// <c>{Prefix}-{namespace}-{recordId}</c>.
    /// </summary>
    /// <remarks>
    /// '-' is not allowed in the prefix: namespace identifiers contain '-', so a prefix "kg-a" with namespace "b" and
    /// a prefix "kg" with namespace "a-b" would produce the same names in a shared vault.
    /// Key Vault names are case-insensitive, so prefixes that differ only in case also collide.
    /// </remarks>
    public string Prefix { get; init; } = "kg";

    /// <summary>Gets the deadline for one store operation, including SDK retries. Defaults to 8 seconds.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Gets the number of SDK retries for transient failures. Defaults to 2.</summary>
    public int MaxRetries { get; init; } = 2;

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material, secret values or credentials.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
}
