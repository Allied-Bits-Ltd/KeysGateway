using Azure.Core;
using Azure.Identity;

using KeysGateway.Backends.Azure.Translations;

namespace KeysGateway.Backends.Azure;

/// <summary>
/// Creates Azure credentials from configuration. Client secrets are deliberately not supported.
/// </summary>
/// <remarks>
/// Production mode accepts only explicit, non-interactive credentials (<see cref="AzureCredentialKinds.ManagedIdentity"/>,
/// <see cref="AzureCredentialKinds.WorkloadIdentity"/>, <see cref="AzureCredentialKinds.ClientCertificate"/>).
/// <c>DefaultAzureCredential</c> and the Azure CLI are refused there because which identity they pick depends on the
/// environment.
/// </remarks>
public static class AzureCredentialFactory
{
    /// <summary>Creates a credential.</summary>
    /// <param name="kind">The kind; see <see cref="AzureCredentialKinds"/>.</param>
    /// <param name="clientId">
    /// The client (application) id: optional for <see cref="AzureCredentialKinds.ManagedIdentity"/> (user-assigned
    /// identity) and <see cref="AzureCredentialKinds.WorkloadIdentity"/> (otherwise read from the environment),
    /// required for <see cref="AzureCredentialKinds.ClientCertificate"/>.
    /// </param>
    /// <param name="tenantId">
    /// The tenant id: optional for <see cref="AzureCredentialKinds.WorkloadIdentity"/>, required for
    /// <see cref="AzureCredentialKinds.ClientCertificate"/>.
    /// </param>
    /// <param name="certificatePath">
    /// The path of a PEM or password-less PFX certificate file with its private key, for
    /// <see cref="AzureCredentialKinds.ClientCertificate"/>.
    /// </param>
    /// <returns>The credential.</returns>
    /// <exception cref="ArgumentException">The kind is unknown or a required argument is missing.</exception>
    public static TokenCredential Create(string kind, string? clientId = null, string? tenantId = null, string? certificatePath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        if (Is(kind, AzureCredentialKinds.ManagedIdentity))
        {
            return new ManagedIdentityCredential(
                string.IsNullOrWhiteSpace(clientId) ? ManagedIdentityId.SystemAssigned : ManagedIdentityId.FromUserAssignedClientId(clientId));
        }

        if (Is(kind, AzureCredentialKinds.WorkloadIdentity))
        {
            WorkloadIdentityCredentialOptions options = new();
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                options.ClientId = clientId;
            }

            if (!string.IsNullOrWhiteSpace(tenantId))
            {
                options.TenantId = tenantId;
            }

            return new WorkloadIdentityCredential(options);
        }

        if (Is(kind, AzureCredentialKinds.ClientCertificate))
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
            ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
            ArgumentException.ThrowIfNullOrWhiteSpace(certificatePath);
            return new ClientCertificateCredential(tenantId, clientId, certificatePath);
        }

        if (Is(kind, AzureCredentialKinds.AzureCli))
        {
            return new AzureCliCredential();
        }

        if (Is(kind, AzureCredentialKinds.Default))
        {
            return new DefaultAzureCredential();
        }

        string supported = string.Join(
            ", ",
            AzureCredentialKinds.ManagedIdentity,
            AzureCredentialKinds.WorkloadIdentity,
            AzureCredentialKinds.ClientCertificate,
            AzureCredentialKinds.AzureCli,
            AzureCredentialKinds.Default);
        throw new ArgumentException(AzureMessages.CredentialKindUnknown.Filled(supported), nameof(kind));
    }

    /// <summary>Gets a value indicating whether a credential kind may be used in Production mode.</summary>
    /// <param name="kind">The kind.</param>
    /// <returns><see langword="true"/> for ManagedIdentity, WorkloadIdentity and ClientCertificate; <see langword="false"/> otherwise, including unknown kinds.</returns>
    public static bool IsProductionAllowed(string kind)
        => kind is not null
            && (Is(kind, AzureCredentialKinds.ManagedIdentity) || Is(kind, AzureCredentialKinds.WorkloadIdentity) || Is(kind, AzureCredentialKinds.ClientCertificate));

    private static bool Is(string kind, string expected) => string.Equals(kind.Trim(), expected, StringComparison.OrdinalIgnoreCase);
}
