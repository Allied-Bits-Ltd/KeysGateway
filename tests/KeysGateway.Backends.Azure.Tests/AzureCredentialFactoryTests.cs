using Azure.Core;
using Azure.Identity;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureCredentialFactoryTests
{
    [Theory]
    [InlineData("ManagedIdentity", true)]
    [InlineData("managedidentity", true)]
    [InlineData("WorkloadIdentity", true)]
    [InlineData("ClientCertificate", true)]
    [InlineData("AzureCli", false)]
    [InlineData("Default", false)]
    [InlineData("ClientSecret", false)]
    [InlineData("", false)]
    public void Only_explicit_non_interactive_credentials_are_allowed_in_production(string kind, bool allowed)
        => Assert.Equal(allowed, AzureCredentialFactory.IsProductionAllowed(kind));

    [Fact]
    public void Creates_the_requested_credential_types()
    {
        Assert.IsType<ManagedIdentityCredential>(AzureCredentialFactory.Create(AzureCredentialKinds.ManagedIdentity));
        Assert.IsType<ManagedIdentityCredential>(AzureCredentialFactory.Create(AzureCredentialKinds.ManagedIdentity, clientId: "00000000-0000-0000-0000-000000000001"));
        Assert.IsType<WorkloadIdentityCredential>(AzureCredentialFactory.Create(AzureCredentialKinds.WorkloadIdentity, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"));
        Assert.IsType<AzureCliCredential>(AzureCredentialFactory.Create(AzureCredentialKinds.AzureCli));
        Assert.IsType<DefaultAzureCredential>(AzureCredentialFactory.Create(AzureCredentialKinds.Default));
        TokenCredential certificate = AzureCredentialFactory.Create(
            AzureCredentialKinds.ClientCertificate, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", Path.Combine(Path.GetTempPath(), "kg-none.pem"));
        Assert.IsType<ClientCertificateCredential>(certificate);
    }

    [Fact]
    public void Client_certificate_requires_tenant_client_and_path()
    {
        Assert.ThrowsAny<ArgumentException>(() => AzureCredentialFactory.Create(AzureCredentialKinds.ClientCertificate, clientId: "c", certificatePath: "p"));
        Assert.ThrowsAny<ArgumentException>(() => AzureCredentialFactory.Create(AzureCredentialKinds.ClientCertificate, tenantId: "t", certificatePath: "p"));
        Assert.ThrowsAny<ArgumentException>(() => AzureCredentialFactory.Create(AzureCredentialKinds.ClientCertificate, clientId: "c", tenantId: "t"));
    }

    [Fact]
    public void Unknown_kinds_and_client_secrets_are_refused()
    {
        Assert.Throws<ArgumentException>(() => AzureCredentialFactory.Create("ClientSecret"));
        Assert.ThrowsAny<ArgumentException>(() => AzureCredentialFactory.Create(" "));
    }
}
