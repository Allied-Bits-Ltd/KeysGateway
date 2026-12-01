namespace KeysGateway.Server.Configuration;

/// <summary>A key protector (the key-encryption key).</summary>
public sealed class ProtectorConfiguration
{
    /// <summary>Gets or sets the type: <c>AwsKms</c>, <c>AzureKeyVaultKey</c>, or <c>Development</c> (development only).</summary>
    public string Type { get; set; } = "Development";

    /// <summary>Gets or sets the AWS region (AwsKms).</summary>
    public string? Region { get; set; }

    /// <summary>Gets or sets the key identifier: a KMS key ARN, key id or alias (AwsKms), or a Key Vault key URI (AzureKeyVaultKey).</summary>
    public string? KeyId { get; set; }

    /// <summary>Gets or sets the Key Vault wrapping algorithm (AzureKeyVaultKey): <c>RSA-OAEP-256</c> (default) or <c>A256KW</c>.</summary>
    public string? Algorithm { get; set; }

    /// <summary>
    /// Gets further KMS key ARNs whose records may still be unwrapped (AwsKms), for example the previous KEK during a
    /// migration. Unwrap refuses any other key.
    /// </summary>
    public IList<string> AllowedKeyArns { get; } = [];

    /// <summary>Gets or sets the environment variable holding a base64 256-bit development key (Development; otherwise a random key per process).</summary>
    public string? DevelopmentKeyEnvironmentVariable { get; set; }
}
