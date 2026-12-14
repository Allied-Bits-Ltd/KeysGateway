using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Security;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Tests.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Hosting;

/// <summary>
/// End-to-end tests of the KMIP TLS listener over real loopback sockets with mutual TLS.
/// </summary>
public sealed class KmipTlsListenerTests : IAsyncLifetime
{
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(255 - i))];

    private readonly TestPki pki = TestPki.Create();
    private readonly TestPki otherPki = TestPki.Create("Other");
    private readonly CollectingLoggerFactory logs = new();
    private readonly KmipTestHost host;
    private X509Certificate2 serverCert = null!;
    private KmipTlsListener listener = null!;
    private int port;

    public KmipTlsListenerTests()
    {
        host = new KmipTestHost(logs: logs);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = new()
        {
            Address = IPAddress.Loopback,
            Port = 0,
            ServerCertificate = serverCert,
            MaxMessageSize = 64 * 1024,
            IdleTimeout = TimeSpan.FromSeconds(5),
            MessageReadTimeout = TimeSpan.FromSeconds(5),
        };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg-tde-1", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        listener = new KmipTlsListener(options, host.Engine, new Logger<KmipTlsListener>(logs));
        await listener.StartAsync(Ct);
        port = (await listener.Started.WaitAsync(TimeSpan.FromSeconds(10), Ct)).Port;
    }

    public async ValueTask DisposeAsync()
    {
        await listener.StopAsync(CancellationToken.None);
        listener.Dispose();
        serverCert.Dispose();
        host.Dispose();
        pki.Dispose();
        otherPki.Dispose();
        logs.Dispose();
    }

    [Fact]
    public async Task Connections_are_described_at_debug_and_trace_without_key_material()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        await using (KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki))
        {
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("logged", Key)]))))));
            string uid = Assert.Single(BatchItems(await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("logged")]))))
                .Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(await kmip.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid))]))))));
        }

        using X509Certificate2 stranger = pki.IssueClient("someone-else");
        await using (KmipClient denied = await KmipClient.ConnectAsync(port, stranger, pki))
        {
            await denied.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        }

        // The server logs the close after the client has gone; wait for both connections.
        for (int i = 0; i < 100 && logs.Entries.Count(e => e.EventId == 3111) < 2; i++)
        {
            await Task.Delay(50, Ct);
        }

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        HashSet<int> ids = [.. entries.Select(e => e.EventId)];
        Assert.All([3101, 3102, 3103, 3105, 3106, 3107, 3108, 3111, 3120, 3121, 3123], id => Assert.Contains(id, ids));
        Assert.Contains(entries, e => e.EventId == 3105 && e.Message.Contains("pg-tde-1", StringComparison.Ordinal) && e.Message.Contains("SubjectCommonName", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 3106 && e.Message.Contains("someone-else", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 3111 && e.Message.Contains("after 3 requests", StringComparison.Ordinal) && e.Message.Contains("client-closed", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 3111 && e.Message.Contains("unknown-client", StringComparison.Ordinal));

        string all = string.Join("\n", entries.Select(e => e.Text));
        Assert.DoesNotContain(Convert.ToHexString(Key), all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(Key), all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pg_tde_sequence_over_mutual_tls()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        await using KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki);

        TtlvItem reg = await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("principal-1", Key)]));
        Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(reg))));
        string uid = Assert.Single(BatchItems(await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("principal-1")]))))
            .Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;

        // pg_tde opens a new connection per call: use a second connection for Get.
        await using KmipClient second = await KmipClient.ConnectAsync(port, client, pki);
        TtlvItem got = await second.SendAsync(Request(KmipVersion.V14,
        [
            Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid)),
            Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), TtlvItem.TextString(KmipTag.AttributeName, "State")),
        ]));
        IReadOnlyList<TtlvItem> items = BatchItems(got);
        Assert.Equal(2, items.Count);
        Assert.Equal(Key, items[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.SymmetricKey)!.Find(KmipTag.KeyBlock)!
            .Find(KmipTag.KeyValue)!.Find(KmipTag.KeyMaterial)!.ByteStringValue.ToArray());
    }

    [Fact]
    public async Task Valid_certificate_without_a_matching_rule_is_denied_per_request()
    {
        using X509Certificate2 client = pki.IssueClient("someone-else");
        await using KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki);
        TtlvItem response = await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(response))));
    }

    [Fact]
    public async Task Certificate_from_an_untrusted_ca_fails_the_handshake()
    {
        using X509Certificate2 client = otherPki.IssueClient("pg-tde-1");
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki);
            await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        });
    }

    [Fact]
    public async Task Expired_client_certificate_fails_the_handshake()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1", options: TestPki.CertificateOptions.Expired);
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki);
            await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        });
    }

    [Fact]
    public async Task Server_certificate_only_client_certificate_fails_the_handshake()
    {
        using X509Certificate2 wrongUsage = pki.IssueClient("pg-tde-1", options: TestPki.CertificateOptions.WrongUsage);
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using KmipClient kmip = await KmipClient.ConnectAsync(port, wrongUsage, pki);
            await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        });
    }

    [Fact]
    public async Task Missing_client_certificate_fails_the_handshake()
    {
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using KmipClient kmip = await KmipClient.ConnectAsync(port, null, pki);
            await kmip.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        });
    }

    [Fact]
    public async Task Oversized_message_header_closes_the_connection_without_reading_the_body()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        await using KmipClient kmip = await KmipClient.ConnectAsync(port, client, pki);
        await kmip.Stream.WriteAsync(Convert.FromHexString("42007801" + "7FFFFFF8"), Ct);
        await kmip.Stream.FlushAsync(Ct);
        byte[] buffer = new byte[16];
        int read;
        try
        {
            read = await kmip.Stream.ReadAsync(buffer, Ct);
        }
        catch (IOException)
        {
            read = 0;
        }

        Assert.Equal(0, read);
    }

    [Fact]
    public void Rules_match_by_san_uri_and_spki_fingerprint()
    {
        using X509Certificate2 spiffe = pki.IssueClient("svc", sanUri: new Uri("spiffe://example.test/pg/1"));
        string spki = Convert.ToHexString(SHA256.HashData(spiffe.PublicKey.ExportSubjectPublicKeyInfo()));
        KmipServerOptions options = new();
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "by-uri", Namespace = NamespaceId.Parse("a"), SanUri = "spiffe://example.test/pg/1" });
        options.ClientRules.Add(new KmipClientRule { Name = "by-spki", Namespace = NamespaceId.Parse("b"), SpkiSha256 = spki.ToLowerInvariant() });
        ClientCertificateAuthenticator authenticator = new(options);
        Assert.True(authenticator.Validate(spiffe, null));
        Assert.Equal("by-uri", authenticator.Authenticate(spiffe)!.Id);

        options.ClientRules.RemoveAt(0);
        Assert.Equal("by-spki", new ClientCertificateAuthenticator(options).Authenticate(spiffe)!.Id);

        using X509Certificate2 other = pki.IssueClient("svc2");
        Assert.Null(new ClientCertificateAuthenticator(options).Authenticate(other));
    }

    [Fact]
    public void Rules_without_criteria_are_rejected_at_startup()
    {
        KmipServerOptions options = new();
        options.ClientRules.Add(new KmipClientRule { Name = "everyone", Namespace = NamespaceId.Parse("a") });
        Assert.Throws<ArgumentException>(() => new ClientCertificateAuthenticator(options));
    }

    [Fact]
    public async Task Refusing_all_clients_denies_open_and_new_connections()
    {
        await using KmipClient open = await KmipClient.ConnectAsync(port, pki.IssueClient("pg-tde-1"), pki);
        Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(await open.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));

        listener.RefuseAllClients(); // a reload that disables KMIP

        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await open.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
        await using KmipClient later = await KmipClient.ConnectAsync(port, pki.IssueClient("pg-tde-1"), pki);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await later.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
    }

    [Fact]
    public async Task Reload_applies_new_client_rules_and_server_certificate_to_new_connections()
    {
        using X509Certificate2 client = pki.IssueClient("newcomer");
        await using (KmipClient before = await KmipClient.ConnectAsync(port, client, pki))
        {
            Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await before.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
        }

        await using KmipClient open = await KmipClient.ConnectAsync(port, pki.IssueClient("pg-tde-1"), pki);

        using X509Certificate2 rotated = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions updated = new() { ServerCertificate = rotated };
        updated.TrustedClientRoots.Add(pki.TrustAnchor);
        updated.ClientRules.Add(new KmipClientRule { Name = "newcomer", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "newcomer" });
        listener.Reload(updated);

        await using (KmipClient after = await KmipClient.ConnectAsync(port, client, pki))
        {
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(await after.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
            Assert.Equal(rotated.Thumbprint, X509CertificateLoader.LoadCertificate(after.Stream.RemoteCertificate!.GetRawCertData()).Thumbprint);
        }

        // An open connection is re-matched after the reload: its rule was removed, so it is denied at once, and a new connection from the removed rule is denied too.
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await open.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
        await using KmipClient removed = await KmipClient.ConnectAsync(port, pki.IssueClient("pg-tde-1"), pki);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await removed.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));

        // Invalid settings are refused and change nothing.
        KmipServerOptions invalid = new() { ServerCertificate = rotated };
        invalid.ClientRules.Add(new KmipClientRule { Name = "matches-everyone", Namespace = NamespaceId.Parse("pg-a") });
        Assert.Throws<ArgumentException>(() => listener.Reload(invalid));
        await using KmipClient still = await KmipClient.ConnectAsync(port, client, pki);
        Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(await still.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]))))));
    }

    [Fact]
    public void No_trust_anchors_means_nothing_is_trusted()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        Assert.False(new ClientCertificateAuthenticator(new KmipServerOptions()).Validate(client, null));
    }

    [Fact]
    public void Refused_certificates_are_explained_at_debug()
    {
        using CollectingLoggerFactory collected = new();
        ILogger logger = collected.CreateLogger("test");
        using X509Certificate2 untrusted = otherPki.IssueClient("pg-tde-1");
        KmipServerOptions options = new();
        options.TrustedClientRoots.Add(pki.TrustAnchor);

        Assert.False(new ClientCertificateAuthenticator(new KmipServerOptions()) { Logger = logger }.Validate(untrusted, null));
        Assert.False(new ClientCertificateAuthenticator(options) { Logger = logger }.Validate(untrusted, null));

        Assert.Contains(collected.Entries, e => e.EventId == 3110 && e.Level == LogLevel.Debug && e.Message.Contains(untrusted.Thumbprint, StringComparison.Ordinal));
        Assert.Contains(collected.Entries, e => e.EventId == 3109 && e.Level == LogLevel.Debug && e.Message.Contains(untrusted.Thumbprint, StringComparison.Ordinal));
    }

    private sealed class KmipClient : IAsyncDisposable
    {
        private readonly TcpClient tcp;

        private KmipClient(TcpClient tcp, SslStream stream)
        {
            this.tcp = tcp;
            Stream = stream;
        }

        public SslStream Stream { get; }

        public static async Task<KmipClient> ConnectAsync(int port, X509Certificate2? clientCertificate, TestPki pki)
        {
            TcpClient tcp = new();
            await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
            SslStream ssl = new(tcp.GetStream(), false);
            try
            {
                await ssl.AuthenticateAsClientAsync(
                    new SslClientAuthenticationOptions
                    {
                        TargetHost = "localhost",
                        ClientCertificates = clientCertificate is null ? null : [clientCertificate],
                        RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                        {
                            if (cert is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                            {
                                return false;
                            }

                            using X509Chain chain = new();
                            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                            chain.ChainPolicy.CustomTrustStore.Add(pki.TrustAnchor);
                            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                            using X509Certificate2 c = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                            return chain.Build(c);
                        },
                    },
                    Ct);
            }
            catch
            {
                await ssl.DisposeAsync();
                tcp.Dispose();
                throw;
            }

            return new KmipClient(tcp, ssl);
        }

        public async Task<TtlvItem> SendAsync(TtlvItem request)
        {
            await Stream.WriteAsync(TtlvWriter.Encode(request), Ct);
            await Stream.FlushAsync(Ct);
            byte[] response = await TtlvFraming.ReadMessageAsync(Stream, 1024 * 1024, Ct)
                ?? throw new IOException("The server closed the connection.");
            return TtlvReader.ReadMessage(response);
        }

        public async ValueTask DisposeAsync()
        {
            await Stream.DisposeAsync();
            tcp.Dispose();
        }
    }
}
