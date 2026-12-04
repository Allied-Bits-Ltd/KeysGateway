using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Logging;

/// <summary>
/// TCP (RFC 6587) or TLS (RFC 5425), with octet-counting framing. The TLS server certificate is always validated: its
/// chain must end in the system trust store or in the configured CA file, and it must carry the expected name.
/// </summary>
internal sealed class StreamSyslogTransport : SyslogTransport
{
    private readonly string host;
    private readonly int port;
    private readonly SslClientAuthenticationOptions? tls;
    private TcpClient? client;
    private Stream? stream;

    /// <summary>Initializes a new instance of the <see cref="StreamSyslogTransport"/> class.</summary>
    /// <param name="host">The server.</param>
    /// <param name="port">The port.</param>
    /// <param name="tls">The TLS settings, or <see langword="null"/> for plain TCP.</param>
    public StreamSyslogTransport(string host, int port, SslClientAuthenticationOptions? tls)
    {
        this.host = host;
        this.port = port;
        this.tls = tls;
        Endpoint = string.Create(CultureInfo.InvariantCulture, $"{(tls is null ? "tcp" : "tls")}://{host}:{port}"); // fixed text: endpoint URI
    }

    /// <inheritdoc/>
    public override string Endpoint { get; }

    /// <summary>Builds the TLS client settings. The server certificate is never accepted without validation.</summary>
    /// <param name="serverName">The name the server certificate must carry.</param>
    /// <param name="trustAnchors">The CA certificates to trust instead of the system store, or <see langword="null"/>.</param>
    /// <param name="clientCertificate">The client certificate for mutual TLS, or <see langword="null"/>.</param>
    /// <param name="checkRevocation">Whether revocation is checked online.</param>
    /// <returns>The settings.</returns>
    internal static SslClientAuthenticationOptions TlsOptions(
        string serverName, X509Certificate2Collection? trustAnchors, X509Certificate2? clientCertificate, bool checkRevocation)
    {
        X509RevocationMode revocation = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        SslClientAuthenticationOptions options = new()
        {
            TargetHost = serverName,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = revocation,
        };
        if (trustAnchors is not null)
        {
            X509ChainPolicy policy = new()
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = revocation,
            };
            policy.CustomTrustStore.AddRange(trustAnchors);
            options.CertificateChainPolicy = policy;
        }

        if (clientCertificate is not null)
        {
            options.ClientCertificates = [clientCertificate];
        }

        return options;
    }

    /// <inheritdoc/>
    public override async ValueTask SendAsync(byte[] message, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(OperationTimeout);
        Stream s = stream ?? await ConnectAsync(timeout.Token).ConfigureAwait(false);
        await s.WriteAsync(SyslogFormatter.FrameOctetCounting(message), timeout.Token).ConfigureAwait(false);
        await s.FlushAsync(timeout.Token).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public override async ValueTask ResetAsync()
    {
        if (stream is not null)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            stream = null;
        }

        client?.Dispose();
        client = null;
    }

    private async Task<Stream> ConnectAsync(CancellationToken cancellationToken)
    {
        IPAddress address = await ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        TcpClient created = new(address.AddressFamily) { NoDelay = true };
        try
        {
            await created.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);
            Stream s = created.GetStream();
            if (tls is not null)
            {
                SslStream ssl = new(s, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsClientAsync(tls, cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    await ssl.DisposeAsync().ConfigureAwait(false);
                    throw;
                }

                s = ssl;
            }

            client = created;
            stream = s;
            return s;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }
}
