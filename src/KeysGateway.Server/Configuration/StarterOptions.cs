namespace KeysGateway.Server.Configuration;

/// <summary>The non-secret inputs of <c>config init</c>.</summary>
internal sealed class StarterOptions
{
    /// <summary>Gets or sets the mode: <c>Production</c> or <c>Development</c>.</summary>
    public string Mode { get; set; } = "Production";

    /// <summary>Gets or sets the backend: one of <see cref="StarterConfiguration.Backends"/>.</summary>
    public string Backend { get; set; } = string.Empty;

    /// <summary>Gets or sets the AWS region.</summary>
    public string? AwsRegion { get; set; }

    /// <summary>Gets or sets the KMS key (ARN, key id or alias).</summary>
    public string? AwsKmsKey { get; set; }

    /// <summary>Gets or sets the name prefix of the Secrets Manager records.</summary>
    public string AwsPrefix { get; set; } = "keysgateway";

    /// <summary>Gets or sets the Key Vault key URI.</summary>
    public string? AzureKeyId { get; set; }

    /// <summary>Gets or sets the Key Vault URI that holds the secrets.</summary>
    public string? AzureSecretsVault { get; set; }

    /// <summary>Gets or sets the Azure credential kind: <c>ManagedIdentity</c> or <c>ClientCertificate</c>.</summary>
    public string AzureCredential { get; set; } = "ManagedIdentity";

    /// <summary>Gets or sets the Azure tenant id.</summary>
    public string? AzureTenantId { get; set; }

    /// <summary>Gets or sets the Azure client id.</summary>
    public string? AzureClientId { get; set; }

    /// <summary>Gets or sets the path of the Azure client certificate.</summary>
    public string? AzureCertificate { get; set; }

    /// <summary>Gets or sets the directory of the databases.</summary>
    public string? DataDirectory { get; set; }

    /// <summary>Gets or sets the namespace identifier.</summary>
    public string Namespace { get; set; } = "default";

    /// <summary>Gets or sets a value indicating whether the KMIP endpoint is enabled.</summary>
    public bool KmipEnabled { get; set; } = true;

    /// <summary>Gets or sets the KMIP port.</summary>
    public int KmipPort { get; set; } = StarterConfiguration.DefaultKmipPort;

    /// <summary>Gets or sets a value indicating whether the Vault endpoint is enabled.</summary>
    public bool VaultEnabled { get; set; } = true;

    /// <summary>Gets or sets the Vault port.</summary>
    public int VaultPort { get; set; } = StarterConfiguration.DefaultVaultPort;

    /// <summary>Gets or sets a value indicating whether the health endpoint is enabled.</summary>
    public bool HealthEnabled { get; set; } = true;

    /// <summary>Gets or sets the health port.</summary>
    public int HealthPort { get; set; } = StarterConfiguration.DefaultHealthPort;

    /// <summary>Gets or sets the path of the server certificate (PEM).</summary>
    public string? ServerCertificate { get; set; }

    /// <summary>Gets or sets the path of the server key (PEM).</summary>
    public string? ServerKey { get; set; }

    /// <summary>Gets the paths of the client CA files.</summary>
    public IList<string> ClientCas { get; } = [];

    /// <summary>Gets or sets the path of the pepper file (named only; the content is never read).</summary>
    public string? PepperFile { get; set; }

    /// <summary>Gets or sets the path of the log file.</summary>
    public string? LogFile { get; set; }

    /// <summary>Gets or sets a value indicating whether the operator accepts that a local SQLite material database is the only copy of the keys.</summary>
    public bool AcknowledgeSingleCopy { get; set; }
}
