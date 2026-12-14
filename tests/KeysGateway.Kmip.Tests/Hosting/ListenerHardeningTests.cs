using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Kmip.Hosting;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Tests.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Hosting;

/// <summary>Hardening tests for the KMIP listener and client authentication: handshake limits, message timeouts,
/// denied clients and strict subject matching.</summary>
public sealed class ListenerHardeningTests : IAsyncLifetime
{
    private readonly TestPki pki = TestPki.Create();
    private readonly KmipTestHost host = new();
    private readonly CollectingLoggerFactory logs = new();
    private X509Certificate2 serverCert = null!;
    private KmipTlsListener listener = null!;
    private int port;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = new()
        {
            Address = IPAddress.Loopback,
            Port = 0,
            ServerCertificate = serverCert,
            IdleTimeout = TimeSpan.FromSeconds(10),
            MessageReadTimeout = TimeSpan.FromSeconds(1),
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            MaxPendingHandshakesPerAddress = 3,
        };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        listener = new KmipTlsListener(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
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
        logs.Dispose();
    }

    [Fact]
    public async Task Unfinished_handshakes_are_capped_per_address_and_do_not_take_connection_slots()
    {
        List<TcpClient> silent = [];
        try
        {
            for (int i = 0; i < 3; i++)
            {
                TcpClient tcp = new();
                await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
                silent.Add(tcp); // never sends a ClientHello
            }

            // The fourth unfinished handshake from this address is refused: the server closes it at once.
            using TcpClient refused = new();
            await refused.ConnectAsync(IPAddress.Loopback, port, Ct);
            byte[] buffer = new byte[1];
            int read = await ReadOrZeroAsync(refused.GetStream(), buffer);
            Assert.Equal(0, read);
        }
        finally
        {
            silent.ForEach(t => t.Dispose());
        }

        // The refusal is traced with the per-address count and limit, and the free handshake slots.
        CollectingLoggerFactory.LogEntry refusal = Assert.Single(logs.Entries, e => e.EventId == 3122);
        Assert.Equal(LogLevel.Trace, refusal.Level);
        Assert.Contains("3 pending from this address (limit 3)", refusal.Message, StringComparison.Ordinal);

        // Once those are gone, a real client is served.
        await Task.Delay(200, Ct);
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        await using SslStream ssl = await ConnectAsync(client);
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
    }

    [Fact]
    public async Task A_slow_sender_is_cut_off_by_the_message_timeout_not_the_idle_timeout()
    {
        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        await using SslStream ssl = await ConnectAsync(client);
        byte[] message = TtlvWriter.Encode(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        await ssl.WriteAsync(message.AsMemory(0, 4), Ct); // half a header, then nothing
        await ssl.FlushAsync(Ct);
        System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
        int read = await ReadOrZeroAsync(ssl, new byte[1]);
        Assert.Equal(0, read);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(6), $"cut off after {watch.Elapsed}"); // message timeout 1 s, idle 10 s

        // The timeout is traced with the phase it happened in and that phase's limit.
        CollectingLoggerFactory.LogEntry timeout = await WaitForEventAsync(3124);
        Assert.Equal(LogLevel.Trace, timeout.Level);
        Assert.Contains("timed out in phase message (limit 1000 ms)", timeout.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failed_accept_is_logged_and_the_listener_keeps_accepting()
    {
        // A SocketException from accept (too many open files) stopped the listener and,
        // with it, the gateway. The first accept fails here; the next connection must be served.
        KmipServerOptions options = new() { Address = IPAddress.Loopback, Port = 0, ServerCertificate = serverCert };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        using CollectingLoggerFactory failingLogs = new();
        int calls = 0;
        using KmipTlsListener failing = new(options, host.Engine, failingLogs.CreateLogger<KmipTlsListener>())
        {
            AcceptConnection = (socket, ct) => Interlocked.Increment(ref calls) == 1
                ? ValueTask.FromException<Socket>(new SocketException((int)SocketError.TooManyOpenSockets))
                : socket.AcceptAsync(ct),
        };
        await failing.StartAsync(Ct);
        try
        {
            int failingPort = (await failing.Started.WaitAsync(TimeSpan.FromSeconds(10), Ct)).Port;
            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await using SslStream ssl = await ConnectAsync(client, failingPort);
            Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));

            CollectingLoggerFactory.LogEntry failed = Assert.Single(failingLogs.Entries, e => e.EventId == 3013);
            Assert.Equal(LogLevel.Warning, failed.Level);
            Assert.Contains(nameof(SocketError.TooManyOpenSockets), failed.Message, StringComparison.Ordinal);
            Assert.Contains("500 ms", failed.Message, StringComparison.Ordinal);
            Assert.True(calls >= 2);
        }
        finally
        {
            await failing.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Connections_reset_before_accept_do_not_delay_the_next_accept()
    {
        // The listener waited 500 ms after every failed accept, so anyone who reset connections in the backlog could
        // stall every accept. Here 40 accepts fail with a reset (20 s of waiting before the fix).
        KmipServerOptions options = new() { Address = IPAddress.Loopback, Port = 0, ServerCertificate = serverCert };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        using CollectingLoggerFactory failingLogs = new();
        int calls = 0;
        using KmipTlsListener failing = new(options, host.Engine, failingLogs.CreateLogger<KmipTlsListener>())
        {
            AcceptConnection = (socket, ct) =>
            {
                int call = Interlocked.Increment(ref calls);
                if (call > 40)
                {
                    return socket.AcceptAsync(ct);
                }

                SocketError error = call % 2 == 0 ? SocketError.ConnectionReset : SocketError.ConnectionAborted;
                return ValueTask.FromException<Socket>(new SocketException((int)error));
            },
        };
        System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
        await failing.StartAsync(Ct);
        try
        {
            int failingPort = (await failing.Started.WaitAsync(TimeSpan.FromSeconds(30), Ct)).Port;
            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await using SslStream ssl = await ConnectAsync(client, failingPort);
            Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), $"served after {watch.Elapsed}");

            List<CollectingLoggerFactory.LogEntry> failed = [.. failingLogs.Entries.Where(e => e.EventId == 3129)];
            Assert.Equal(40, failed.Count);
            Assert.All(failed, e => Assert.Equal(LogLevel.Debug, e.Level));
            Assert.Contains(failed, e => e.Message.Contains(nameof(SocketError.ConnectionReset), StringComparison.Ordinal));
            Assert.Contains(failed, e => e.Message.Contains(nameof(SocketError.ConnectionAborted), StringComparison.Ordinal));
            Assert.DoesNotContain(failingLogs.Entries, e => e.EventId == 3013);
        }
        finally
        {
            await failing.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData(SocketError.ConnectionReset, true)]
    [InlineData(SocketError.ConnectionAborted, true)]
    [InlineData(SocketError.NetworkUnreachable, true)]
    [InlineData(SocketError.TooManyOpenSockets, false)]
    [InlineData(SocketError.NoBufferSpaceAvailable, false)]
    [InlineData(SocketError.AccessDenied, false)]
    public void Only_per_connection_accept_errors_skip_the_back_off(SocketError error, bool perConnection)
    {
        // Resource exhaustion keeps the pause, so that a full file table does not turn the accept loop into a busy loop.
        Assert.Equal(perConnection, KmipTlsListener.IsConnectionError(error));
    }

    [Fact]
    public async Task A_certificate_without_a_matching_rule_gets_one_denied_response_then_the_connection_closes()
    {
        using X509Certificate2 client = pki.IssueClient("stranger");
        await using SslStream ssl = await ConnectAsync(client);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
        Assert.Equal(0, await ReadOrZeroAsync(ssl, new byte[1]));
    }

    [Fact]
    public void A_cn_rule_matches_only_the_cn_attribute_and_blank_criteria_are_refused()
    {
        KmipServerOptions options = new();
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        ClientCertificateAuthenticator authenticator = new(options);

        using X509Certificate2 organizationOnly = IssueWithSubject("O=pg-tde-1");
        using X509Certificate2 unitOnly = IssueWithSubject("OU=pg-tde-1, O=Other");
        using X509Certificate2 twoCns = IssueWithSubject("CN=pg-tde-1, CN=other");
        using X509Certificate2 realCn = IssueWithSubject("CN=pg-tde-1, O=Example");
        Assert.Null(authenticator.Authenticate(organizationOnly)); // GetNameInfo(SimpleName) would have returned "pg-tde-1"
        Assert.Null(authenticator.Authenticate(unitOnly));
        Assert.Null(authenticator.Authenticate(twoCns));
        Assert.Equal("pg", authenticator.Authenticate(realCn)?.Id);

        KmipServerOptions blank = new();
        blank.ClientRules.Add(new KmipClientRule { Name = "blank", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = " " });
        Assert.Throws<ArgumentException>(() => new ClientCertificateAuthenticator(blank));
    }

    private async Task<CollectingLoggerFactory.LogEntry> WaitForEventAsync(int eventId)
    {
        // The server logs after it closes the connection's work, so give it a moment.
        for (int i = 0; i < 50; i++)
        {
            CollectingLoggerFactory.LogEntry? entry = logs.Entries.FirstOrDefault(e => e.EventId == eventId);
            if (entry is not null)
            {
                return entry;
            }

            await Task.Delay(100, Ct);
        }

        throw new Xunit.Sdk.XunitException($"event {eventId} was not logged");
    }

    private static async Task<int> ReadOrZeroAsync(Stream stream, byte[] buffer)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            return await stream.ReadAsync(buffer, timeout.Token);
        }
        catch (IOException)
        {
            return 0; // reset by the server counts as closed
        }
    }

    private static async Task<TtlvItem> SendAsync(SslStream ssl, TtlvItem request)
    {
        await ssl.WriteAsync(TtlvWriter.Encode(request), Ct);
        await ssl.FlushAsync(Ct);
        byte[] response = (await TtlvFraming.ReadMessageAsync(ssl, 1024 * 1024, Ct))!;
        return TtlvReader.Read(response);
    }

    private X509Certificate2 IssueWithSubject(string subject)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using X509Certificate2 issued = request.Create(pki.Issuer, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
        return issued.CopyWithPrivateKey(key);
    }

    private async Task<SslStream> ConnectAsync(X509Certificate2 client, int? toPort = null)
    {
#pragma warning disable CA2000, S2930 // The SslStream owns the network stream; the socket closes with it.
        TcpClient tcp = new();
#pragma warning restore CA2000, S2930
        await tcp.ConnectAsync(IPAddress.Loopback, toPort ?? port, Ct);
        SslStream ssl = new(tcp.GetStream(), false);
        await ssl.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                ClientCertificates = [client],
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
                    using X509Certificate2 presented = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                    return chain.Build(presented);
                },
            },
            Ct);
        return ssl;
    }
}
