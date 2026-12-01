namespace KeysGateway.Server.Configuration;

/// <summary>A material store.</summary>
public sealed class MaterialStoreConfiguration
{
    /// <summary>
    /// Gets or sets the type: <c>AwsSecretsManager</c>, <c>AzureKeyVaultSecrets</c>, <c>SqliteMaterial</c> (opt-in: the
    /// local database is the only copy of the keys), or <c>InMemory</c> (development only).
    /// </summary>
    public string Type { get; set; } = "InMemory";

    /// <summary>Gets or sets the AWS region (AwsSecretsManager).</summary>
    public string? Region { get; set; }

    /// <summary>Gets or sets the name prefix of stored records (default "keysgateway" on AWS, "kg" on Azure).</summary>
    public string? Prefix { get; set; }

    /// <summary>Gets or sets the KMS key Secrets Manager uses for its own encryption (AwsSecretsManager, optional).</summary>
    public string? KmsKeyId { get; set; }

    /// <summary>Gets or sets the vault URI (AzureKeyVaultSecrets), for example <c>https://&lt;vault&gt;.vault.azure.net/</c>.</summary>
    public string? VaultUri { get; set; }

    /// <summary>Gets or sets the SQLite database path (SqliteMaterial); a separate file from the metadata database is recommended.</summary>
    public string? Path { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the operator acknowledges that a SqliteMaterial database is the only copy of
    /// the key material, so losing it loses every key (required for SqliteMaterial).
    /// </summary>
    public bool AcknowledgeSingleCopy { get; set; }

    /// <summary>Gets or sets the backup directory for SqliteMaterial (required in Production mode; must not be the database's own directory).</summary>
    public string? BackupDirectory { get; set; }

    /// <summary>Gets or sets how often SqliteMaterial is backed up (default 1 hour).</summary>
    public TimeSpan BackupInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Gets or sets how many SqliteMaterial backups are kept (default 48).</summary>
    public int BackupRetention { get; set; } = 48;

    /// <summary>Gets or sets the number of encrypted records cached in memory (0 disables the cache; default 10,000).</summary>
    public int CacheCapacity { get; set; } = 10_000;
}
