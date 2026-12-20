using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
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

/// <summary>
/// Connection starvation of the KMIP listener: silent connections, connections from many source addresses, resets and
/// certificates without a matching rule must not keep legitimate clients out.
/// </summary>
public sealed class ConnectionStarvationTests : IDisposable
{
    private static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan EventDeadline = TimeSpan.FromSeconds(30);

    private readonly TestPki pki = TestPki.Create();
    private readonly KmipTestHost host = new();
    private readonly CollectingLoggerFactory logs = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        host.Dispose();
        pki.Dispose();
        logs.Dispose();
    }

    [Fact]
    public async Task Silent_connections_give_their_handshake_slots_back_after_the_client_hello_timeout()
    {
        // Connections that never send a ClientHello held every handshake slot for the whole handshake timeout.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.MaxPendingHandshakes = 4; // three of them for addresses without an authenticated client
        options.MaxPendingHandshakesPerAddress = 4;
        options.ClientHelloTimeout = TimeSpan.FromSeconds(2);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        List<TcpClient> silent = [];
        try
        {
            for (int i = 0; i < 3; i++)
            {
                TcpClient tcp = new();
                silent.Add(tcp);
                await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
            }

            await WaitForEventAsync(3124, 3); // the three silent connections time out in the client-hello phase (3004 is logged once per address)

            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await using SslStream ssl = await ConnectAsync(client, port);
            TtlvItem response = await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")]));
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(response))));
            Assert.Contains(logs.Entries, e => e.EventId == 3124 && e.Message.Contains("client-hello", StringComparison.Ordinal));
        }
        finally
        {
            silent.ForEach(t => t.Dispose());
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task A_partial_client_hello_gives_its_handshake_slot_back_after_the_client_hello_timeout()
    {
        // One byte of a ClientHello used to hold a handshake slot for the whole handshake timeout.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.ClientHelloTimeout = TimeSpan.FromSeconds(1);
        options.HandshakeTimeout = TimeSpan.FromMinutes(2);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            using TcpClient tcp = new();
            await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
            NetworkStream stream = tcp.GetStream();
            byte[] partial = [22, 3, 1, 2, 0, 1, 0, 1, 252, 3, 3]; // a handshake record header announcing 512 bytes, then 6
            await stream.WriteAsync(partial, Ct);
            await stream.FlushAsync(Ct);

            long start = Stopwatch.GetTimestamp();
            byte[] buffer = new byte[1];
            Exception? closed = await Record.ExceptionAsync(async () => Assert.Equal(0, await stream.ReadAsync(buffer, Ct).AsTask().WaitAsync(ClientTimeout, Ct)));
            Assert.True(closed is null or IOException, closed?.ToString());
            Assert.True(Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(30), "the connection was held past the ClientHello timeout");

            await WaitForEventAsync(3124, 1);
            Assert.Contains(logs.Entries, e => e.EventId == 3124 && e.Message.Contains("client-hello", StringComparison.Ordinal));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3124 && e.Message.Contains("phase handshake", StringComparison.Ordinal));
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Connections_from_many_addresses_cannot_take_the_slots_reserved_for_known_clients()
    {
        // 32 source addresses with 8 silent connections each filled all 256 handshake slots (the defaults), and a
        // client that had connected before was refused for as long as the connections were renewed.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.ClientHelloTimeout = TimeSpan.FromMinutes(2); // the silent connections stay for the whole test
        Assert.Equal(256, options.MaxPendingHandshakes);
        Assert.Equal(8, options.MaxPendingHandshakesPerAddress);
        int reserved = KmipTlsListener.ReservedHandshakes(options.MaxPendingHandshakes);
        Assert.Equal(64, reserved);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        using X509Certificate2 stranger = pki.IssueClient("stranger");
        List<Socket> silent = [];
        try
        {
            // The client connects once from 127.0.0.1; a certificate without a rule does not make 127.0.0.40 known.
            await using (SslStream first = await ConnectAsync(client, port))
            {
                Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(first, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
            }

            await using (SslStream unmatched = await ConnectAsync(stranger, port, Address(40)))
            {
                Assert.Equal(KmipResultReason.PermissionDenied, Reason(BatchItems(await SendAsync(unmatched, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
            }

            await WaitForEventAsync(3111, 2); // both connections closed: their handshake slots are free again
            CollectingLoggerFactory.LogEntry known = Assert.Single(logs.Entries, e => e.EventId == 3128);
            Assert.Equal(LogLevel.Trace, known.Level);
            Assert.Contains("127.0.0.1", known.Message, StringComparison.Ordinal);

            int acceptedBefore = logs.Entries.Count(e => e.EventId == 3101);
            for (int a = 2; a < 34; a++)
            {
                if (!await TryOpenSilentAsync(silent, Address(a), port, 8))
                {
                    Assert.Skip("This system cannot use other loopback addresses than 127.0.0.1.");
                }
            }

            // 192 connections are accepted, 64 are refused although 64 slots are still free.
            await WaitForEventAsync(3127, 256 - (256 - reserved));
            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3101) - acceptedBefore >= 256 - reserved, "the silent connections were not accepted");
            Assert.Equal(256 - reserved, logs.Entries.Count(e => e.EventId == 3101) - acceptedBefore);
            CollectingLoggerFactory.LogEntry refused = logs.Entries.First(e => e.EventId == 3127);
            Assert.Equal(LogLevel.Trace, refused.Level);
            Assert.Contains("192", refused.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3122);

            // A client from an address that never authenticated is refused while the flood lasts...
            int refusedBefore = logs.Entries.Count(e => e.EventId == 3127);
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using SslStream ssl = await ConnectAsync(client, port, Address(34));
                await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")]));
            });
            await WaitForEventAsync(3127, refusedBefore + 1);
            Assert.Contains("127.0.0.34", logs.Entries.Last(e => e.EventId == 3127).Message, StringComparison.Ordinal);

            // ...and the stranger's address is not known either, but the client that connected before gets in.
            int strangerBefore = logs.Entries.Count(e => e.EventId == 3127);
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using SslStream ssl = await ConnectAsync(stranger, port, Address(40));
                await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")]));
            });
            await WaitForEventAsync(3127, strangerBefore + 1);

            await using SslStream again = await ConnectAsync(client, port);
            Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(again, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
            Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);
        }
        finally
        {
            silent.ForEach(s => s.Dispose());
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task A_flood_of_new_matching_addresses_does_not_push_an_established_client_out_of_the_known_list()
    {
        // Any certificate that matched a client rule added its address to the known list and pushed out the oldest entry:
        // a client with many addresses could flush the clients the gateway had served from the reserve.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        ManualClock clock = new();
        using KmipTlsListener listener = new(Options(serverCert), host.Engine, logs.CreateLogger<KmipTlsListener>())
        {
            Time = clock,
            KnownAddressCapacity = 4, // three of them may be established
        };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        try
        {
            // A handshake alone does not make an address known: the client must send a request.
            await using (SslStream silent = await ConnectAsync(client, port))
            {
                // closed without a request
            }

            await WaitForEventAsync(3111, 1);
            Assert.False(listener.IsKnownAddressForTests("127.0.0.1"));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3128);

            // The client works from 127.0.0.1, and again an hour later: its address is established.
            await LocateAsync(client, port);
            Assert.True(listener.IsKnownAddressForTests("127.0.0.1"));
            clock.Advance(TimeSpan.FromHours(1));
            await LocateAsync(client, port);
            CollectingLoggerFactory.LogEntry established = Assert.Single(logs.Entries, e => e.EventId == 3136);
            Assert.Contains("127.0.0.1", established.Message, StringComparison.Ordinal);

            // Six new addresses with a matching certificate, each working twice, fill the list again and again.
            for (int a = 2; a < 8; a++)
            {
                if (!await TryLocateAsync(client, port, Address(a)) || !await TryLocateAsync(client, port, Address(a)))
                {
                    Assert.Skip("This system cannot use other loopback addresses than 127.0.0.1.");
                }

                clock.Advance(TimeSpan.FromSeconds(1));
            }

            Assert.True(listener.IsKnownAddressForTests("127.0.0.1"));
            Assert.False(listener.IsKnownAddressForTests("127.0.0.2"));
            Assert.True(listener.IsKnownAddressForTests("127.0.0.7"));
            Assert.Equal(3, logs.Entries.Count(e => e.EventId == 3137));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3137 && e.Message.StartsWith("KMIP client address 127.0.0.1,", StringComparison.Ordinal));
            Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Connections_reset_before_the_client_hello_are_no_errors()
    {
        // A connection reset before its ClientHello (a port scan, a load balancer's TCP check) was logged as an
        // unexpected failure at Error level, once per connection and without a throttle.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            for (int i = 0; i < 20; i++)
            {
                using Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(IPAddress.Loopback, port, Ct);
                await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3101) > i, "the connection was not accepted");
                socket.LingerState = new LingerOption(true, 0); // close with a reset
                socket.Close();
            }

            // Each accepted connection is closed and logged as such.
            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3111) >= 20, "the reset connections were not closed");
            List<CollectingLoggerFactory.LogEntry> closed = [.. logs.Entries.Where(e => e.EventId == 3111)];
            Assert.All(closed, e => Assert.True(
                e.Message.Contains("(io-error)", StringComparison.Ordinal) || e.Message.Contains("(client-closed)", StringComparison.Ordinal),
                e.Message));
            Assert.All(logs.Entries.Where(e => e.EventId == 3005), e => Assert.Equal(LogLevel.Debug, e.Level));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3010);
            Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);

            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await using SslStream ssl = await ConnectAsync(client, port);
            Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Certificates_without_a_matching_rule_take_no_connection_slot()
    {
        // Four connections with a trusted but unmatched certificate that sent nothing locked out the matched client
        // for as long as they stayed open (forever with Kmip:IdleTimeoutSeconds = 0).
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.MaxConnections = 4;
        options.IdleTimeout = Timeout.InfiniteTimeSpan;
        options.HandshakeTimeout = TimeSpan.FromSeconds(4);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        using X509Certificate2 stranger = pki.IssueClient("stranger");
        List<SslStream> held = [];
        try
        {
            for (int i = 0; i < 4; i++)
            {
                held.Add(await ConnectAsync(stranger, port)); // handshake only, never a request
            }

            // The client's handshake can finish before the server has logged it: wait for the server's events.
            await WaitForEventAsync(3126, 4);

            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await using SslStream ssl = await ConnectAsync(client, port);
            TtlvItem response = await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")]));
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(response))));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3007); // no connection limit reached
            Assert.Equal(4, logs.Entries.Count(e => e is { EventId: 3126, Level: LogLevel.Debug }));

            // The strangers are closed after the handshake timeout although the idle timeout is infinite.
            foreach (SslStream s in held)
            {
                byte[] buffer = new byte[1];
                Exception? closed = await Record.ExceptionAsync(async () => Assert.Equal(0, await s.ReadAsync(buffer, Ct).AsTask().WaitAsync(ClientTimeout, Ct)));
                Assert.True(closed is null or IOException, closed?.ToString());
            }
        }
        finally
        {
            foreach (SslStream s in held)
            {
                await s.DisposeAsync();
            }

            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64")]
    [InlineData("::ffff:192.0.2.7", "192.0.2.7")]
    [InlineData("192.0.2.7", "192.0.2.7")]
    public void Ipv6_addresses_count_per_64_network(string address, string key)
    {
        // One /64 holds more addresses than any per-address cap could count.
        Assert.Equal(key, KmipTlsListener.AddressKey(IPAddress.Parse(address)));
    }

    private static IPAddress Address(int last) => new([127, 0, 0, (byte)last]);

    /// <summary>Connects with the client certificate and sends one Locate, which must succeed.</summary>
    private static async Task LocateAsync(X509Certificate2 client, int port, IPAddress? local = null)
    {
        await using SslStream ssl = await ConnectAsync(client, port, local);
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await SendAsync(ssl, Request(KmipVersion.V14, [PgTdeLocate("x")])))[0]));
    }

    /// <summary>Like <see cref="LocateAsync"/>, from a local address that the system may not offer.</summary>
    /// <returns><see langword="false"/> if the local address cannot be used.</returns>
    private static async Task<bool> TryLocateAsync(X509Certificate2 client, int port, IPAddress local)
    {
        try
        {
            using Socket probe = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            probe.Bind(new IPEndPoint(local, 0));
        }
        catch (SocketException)
        {
            return false;
        }

        await LocateAsync(client, port, local);
        return true;
    }

    private static async Task<bool> TryOpenSilentAsync(List<Socket> sockets, IPAddress local, int port, int count)
    {
        for (int i = 0; i < count; i++)
        {
            Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            sockets.Add(socket);
            try
            {
                socket.Bind(new IPEndPoint(local, 0));
            }
            catch (SocketException)
            {
                return false;
            }

            await socket.ConnectAsync(IPAddress.Loopback, port, Ct);
        }

        return true;
    }

    private KmipServerOptions Options(X509Certificate2 serverCert)
    {
        KmipServerOptions options = new() { Address = IPAddress.Loopback, Port = 0, ServerCertificate = serverCert };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        return options;
    }

    private Task WaitForEventAsync(int eventId, int count)
        => WaitForAsync(() => logs.Entries.Count(e => e.EventId == eventId) >= count, $"event {eventId} logged fewer than {count} times");

    private static async Task WaitForAsync(Func<bool> condition, string message)
    {
        long start = Stopwatch.GetTimestamp();
        while (!condition() && Stopwatch.GetElapsedTime(start) < EventDeadline)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(condition(), message);
    }

    private static async Task<TtlvItem> SendAsync(SslStream ssl, TtlvItem request)
    {
        await ssl.WriteAsync(TtlvWriter.Encode(request), Ct);
        await ssl.FlushAsync(Ct);
        byte[] response = (await TtlvFraming.ReadMessageAsync(ssl, 1024 * 1024, Ct).AsTask().WaitAsync(ClientTimeout, Ct))!;
        return TtlvReader.Read(response);
    }

    private static async Task<SslStream> ConnectAsync(X509Certificate2 client, int port, IPAddress? local = null)
    {
#pragma warning disable CA2000, S2930 // The SslStream owns the network stream; the socket closes with it.
        TcpClient tcp = local is null ? new() : new(new IPEndPoint(local, 0));
#pragma warning restore CA2000, S2930
        try
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            timeout.CancelAfter(ClientTimeout);
            await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            SslStream ssl = new(tcp.GetStream(), false);
            await ssl.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ClientCertificates = [client],
                    RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null,
                },
                timeout.Token);
            return ssl;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    /// <summary>A clock that moves only when told to.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private long ticks = TimeSpan.TicksPerDay;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref ticks);

        public void Advance(TimeSpan by) => Interlocked.Add(ref ticks, by.Ticks);
    }
}
