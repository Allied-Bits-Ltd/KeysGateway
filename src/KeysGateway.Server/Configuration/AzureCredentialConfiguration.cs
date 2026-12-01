namespace KeysGateway.Server.Configuration;

/// <summary>How the gateway authenticates to Azure. No client secrets are accepted.</summary>
public sealed class AzureCredentialConfiguration
{
    /// <summary>
    /// Gets or sets the kind: <c>ManagedIdentity</c> (default), <c>WorkloadIdentity</c>, <c>ClientCertificate</c>, or the
    /// development-only <c>AzureCli</c> and <c>Default</c> (refused in Production mode).
    /// </summary>
    public string Kind { get; set; } = "ManagedIdentity";

    /// <summary>Gets or sets the client (application) id: user-assigned managed identity, or the app for ClientCertificate.</summary>
    public string? ClientId { get; set; }

    /// <summary>Gets or sets the tenant id (ClientCertificate).</summary>
    public string? TenantId { get; set; }

    /// <summary>Gets or sets the certificate path, PEM or PFX without password (ClientCertificate).</summary>
    public string? CertificatePath { get; set; }
}
