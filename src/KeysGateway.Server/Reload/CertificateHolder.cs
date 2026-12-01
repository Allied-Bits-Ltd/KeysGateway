using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Reload;

/// <summary>The current Vault TLS certificate; Kestrel reads it for every new handshake, so it can be replaced live.</summary>
/// <param name="initial">The certificate loaded at start-up.</param>
internal sealed class CertificateHolder(X509Certificate2 initial)
{
    private volatile X509Certificate2 current = initial;

    /// <summary>Gets or sets the certificate used for new connections.</summary>
    public X509Certificate2 Current
    {
        get => current;
        set => current = value ?? throw new ArgumentNullException(nameof(value));
    }
}
