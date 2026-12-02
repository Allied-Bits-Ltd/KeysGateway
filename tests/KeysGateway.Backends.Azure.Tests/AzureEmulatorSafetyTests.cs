using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Azure;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Secrets;

using KeysGateway.Health;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>KEK safety and transport checks against the Key Vault emulator.</summary>
public sealed class AzureEmulatorSafetyTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Disabled_key_is_reported_unsafe()
    {
        SkipIfNeeded();
        (AzureKeyVaultKeyProtector protector, KeyClient keys, string name) = await AzureKeyEmulatorConformanceTests.CreateAsync(Ct);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        KeyVaultKey key = await keys.GetKeyAsync(name, cancellationToken: Ct);
        key.Properties.Enabled = false;
        await keys.UpdateKeyPropertiesAsync(key.Properties, cancellationToken: Ct);
        Assert.Equal(BackendHealthStatus.Unsafe, (await protector.CheckHealthAsync(Ct)).Status);

        key.Properties.Enabled = true;
        await keys.UpdateKeyPropertiesAsync(key.Properties, cancellationToken: Ct);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);
    }

    [Fact]
    public async Task A_client_that_does_not_trust_the_emulator_ca_is_refused()
    {
        SkipIfNeeded();

        // A fresh, unrelated CA: the emulator's certificate must not validate against it.
        using RSA caKey = RSA.Create(2048);
        CertificateRequest request = new("CN=Unrelated test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, 0, critical: true));
        using X509Certificate2 unrelated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        using HttpClientTransport transport = AzureEmulator.CreateTransport(unrelated);
        SecretClient client = AzureEmulator.Secrets(transport);
        RequestFailedException ex = await Assert.ThrowsAnyAsync<RequestFailedException>(() => client.GetSecretAsync("kg-emu-missing", cancellationToken: Ct));
        Assert.Equal(0, ex.Status); // no HTTP response: the TLS handshake was refused
    }

    private static void SkipIfNeeded()
    {
        if (AzureEmulator.SkipReason is { } reason)
        {
            Assert.Skip(reason);
        }
    }
}
