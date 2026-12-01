namespace KeysGateway.Backends.Azure;

/// <summary>
/// The credential kinds accepted by <see cref="AzureCredentialFactory"/>. Comparison is case-insensitive.
/// </summary>
public static class AzureCredentialKinds
{
    /// <summary>A system-assigned or user-assigned managed identity. Allowed in Production mode.</summary>
    public const string ManagedIdentity = "ManagedIdentity";

    /// <summary>Workload identity federation (for example AKS). Allowed in Production mode.</summary>
    public const string WorkloadIdentity = "WorkloadIdentity";

    /// <summary>A service principal authenticating with a certificate file. Allowed in Production mode.</summary>
    public const string ClientCertificate = "ClientCertificate";

    /// <summary>The signed-in Azure CLI user. Development only.</summary>
    public const string AzureCli = "AzureCli";

    /// <summary><c>DefaultAzureCredential</c>, which probes several sources. Development only.</summary>
    public const string Default = "Default";
}
