using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.TestUtilities;

namespace KeysGateway.Kmip.Tests.Tls;

/// <summary>
/// Verifies the test PKI itself, including a real mutual-TLS handshake over loopback with custom root trust, so
/// later KMIP listener tests can rely on it.
/// </summary>
public sealed class TestPkiTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Issued_certificates_chain_to_the_root_with_custom_trust(bool useRsa, bool withIntermediate)
    {
        using TestPki pki = TestPki.Create(useRsa: useRsa, withIntermediate: withIntermediate);
        using X509Certificate2 server = pki.IssueServer(["kmip.test"], [IPAddress.Loopback]);
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        Assert.True(Build(pki, server).Valid);
        Assert.True(Build(pki, client).Valid);
    }

    [Fact]
    public void Certificates_from_another_pki_are_not_trusted()
    {
        using TestPki pki = TestPki.Create();
        using TestPki other = TestPki.Create("Other");
        using X509Certificate2 foreign = other.IssueClient("intruder");
        (bool valid, X509ChainStatusFlags flags) = Build(pki, foreign);
        Assert.False(valid);
        Assert.True(flags.HasFlag(X509ChainStatusFlags.UntrustedRoot) || flags.HasFlag(X509ChainStatusFlags.PartialChain));
    }

    [Fact]
    public void Expired_and_not_yet_valid_certificates_fail_validation()
    {
        using TestPki pki = TestPki.Create();
        using X509Certificate2 expired = pki.IssueClient("old", options: TestPki.CertificateOptions.Expired);
        using X509Certificate2 future = pki.IssueClient("new", options: TestPki.CertificateOptions.NotYetValid);
        Assert.True(Build(pki, expired).Flags.HasFlag(X509ChainStatusFlags.NotTimeValid));
        Assert.True(Build(pki, future).Flags.HasFlag(X509ChainStatusFlags.NotTimeValid));
    }

    [Fact]
    public void Pem_export_writes_ca_certificate_and_key_files()
    {
        using TestPki pki = TestPki.Create(withIntermediate: true);
        using X509Certificate2 server = pki.IssueServer(["kmip.test"]);
        string dir = Path.Combine(Path.GetTempPath(), "kg-pki-" + Guid.NewGuid().ToString("N"));
        try
        {
            pki.ExportPem(dir, new Dictionary<string, X509Certificate2> { ["server"] = server });
            Assert.StartsWith("-----BEGIN CERTIFICATE-----", File.ReadAllText(Path.Combine(dir, "ca.pem")), StringComparison.Ordinal);
            Assert.Equal(2, File.ReadAllText(Path.Combine(dir, "server.pem")).Split("BEGIN CERTIFICATE").Length - 1);
            Assert.Contains("BEGIN PRIVATE KEY", File.ReadAllText(Path.Combine(dir, "server.key")), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Mutual_tls_handshake_succeeds_with_custom_root_trust()
    {
        using TestPki pki = TestPki.Create();
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using X509Certificate2 clientCert = pki.IssueClient("pg-tde-1");
        (string? serverSawClient, SslProtocols protocol) = await HandshakeAsync(pki, serverCert, clientCert, "localhost");
        Assert.Equal(clientCert.Subject, serverSawClient);
        Assert.True(protocol is SslProtocols.Tls12 or SslProtocols.Tls13);
    }

    [Fact]
    public async Task Handshake_fails_for_a_client_from_another_pki()
    {
        using TestPki pki = TestPki.Create();
        using TestPki other = TestPki.Create("Other");
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using X509Certificate2 foreign = other.IssueClient("intruder");
        await Assert.ThrowsAnyAsync<Exception>(() => HandshakeAsync(pki, serverCert, foreign, "localhost"));
    }

    [Fact]
    public async Task Handshake_fails_when_the_server_name_does_not_match()
    {
        using TestPki pki = TestPki.Create();
        using X509Certificate2 serverCert = pki.IssueServer(["kmip.example.test"]);
        using X509Certificate2 clientCert = pki.IssueClient("pg-tde-1");
        await Assert.ThrowsAnyAsync<Exception>(() => HandshakeAsync(pki, serverCert, clientCert, "localhost"));
    }

    private static (bool Valid, X509ChainStatusFlags Flags) Build(TestPki pki, X509Certificate2 certificate)
    {
        using X509Chain chain = new();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(pki.TrustAnchor);
        chain.ChainPolicy.ExtraStore.AddRange(pki.IntermediateCertificates());
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        bool valid = chain.Build(certificate);
        X509ChainStatusFlags flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (acc, s) => acc | s.Status);
        return (valid, flags);
    }

    private static bool Validate(TestPki pki, X509Certificate? certificate, SslPolicyErrors errors, bool checkName)
    {
        if (certificate is null || (checkName && errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)))
        {
            return false;
        }

        using X509Certificate2 cert = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return Build(pki, cert).Valid;
    }

    private static async Task<(string? ClientSubject, SslProtocols Protocol)> HandshakeAsync(
        TestPki pki, X509Certificate2 serverCert, X509Certificate2 clientCert, string targetHost)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task<(string?, SslProtocols)> serverTask = Task.Run(
            async () =>
            {
                using TcpClient accepted = await listener.AcceptTcpClientAsync(ct);
                await using SslStream ssl = new(accepted.GetStream(), false);
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = true,
                        RemoteCertificateValidationCallback = (_, cert, _, errors) => Validate(pki, cert, errors, checkName: false),
                    },
                    ct);
                byte[] buffer = new byte[1];
                await ssl.ReadExactlyAsync(buffer, ct);
                await ssl.WriteAsync(buffer, ct);
                return (ssl.RemoteCertificate?.Subject, ssl.SslProtocol);
            },
            ct);

        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(IPAddress.Loopback, port, ct);
            await using SslStream ssl = new(client.GetStream(), false);
            await ssl.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = targetHost,
                    ClientCertificates = [clientCert],
                    RemoteCertificateValidationCallback = (_, cert, _, errors) => Validate(pki, cert, errors, checkName: true),
                },
                ct);
            await ssl.WriteAsync(new byte[] { 42 }, ct);
            byte[] echo = new byte[1];
            await ssl.ReadExactlyAsync(echo, ct);
        }
        catch
        {
            listener.Stop();
            try
            {
                await serverTask;
            }
            catch (Exception)
            {
                // The server side fails too; the client-side exception is the one under test.
            }

            throw;
        }

        return await serverTask;
    }
}
