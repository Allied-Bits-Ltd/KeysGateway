namespace KeysGateway.Backends.Azure;

/// <summary>
/// Options for <see cref="AzureKeyVaultKeyProtector"/>.
/// </summary>
/// <remarks>Contains no credentials: the caller supplies an <see cref="global::Azure.Core.TokenCredential"/>.</remarks>
public sealed class AzureKeyVaultKeyProtectorOptions
{
    /// <summary>The RSA-OAEP with SHA-256 wrapping algorithm (RSA keys; Standard or Premium vaults).</summary>
    public const string RsaOaep256 = "RSA-OAEP-256";

    /// <summary>The AES-256 key wrap algorithm (oct-HSM keys; Premium vaults or Managed HSM).</summary>
    public const string A256KW = "A256KW";

    /// <summary>
    /// Gets the key-encryption key identifier, for example <c>https://my-vault.vault.azure.net/keys/kek</c>.
    /// A versionless identifier wraps with the current version; the versioned identifier returned by the service is
    /// recorded in every wrapped key, so unwrapping always uses the version that wrapped.
    /// </summary>
    public required Uri KeyId { get; init; }

    /// <summary>Gets the wrapping algorithm: <see cref="RsaOaep256"/> (default) or <see cref="A256KW"/>.</summary>
    public string Algorithm { get; init; } = RsaOaep256;

    /// <summary>Gets the deadline for one operation, including SDK retries. Defaults to 8 seconds.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Gets the number of SDK retries for transient failures. Defaults to 2.</summary>
    public int MaxRetries { get; init; } = 2;

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material, secret values or credentials.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
}
