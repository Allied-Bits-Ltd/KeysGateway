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
/// What the KMIP listener logs about connections it refuses and handshakes that fail, the slots it keeps for known
/// clients across a reload, and how long it waits for a ClientHello.
/// </summary>
public sealed class HandshakeRefusalTests : IDisposable
{
    private static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan EventDeadline = TimeSpan.FromSeconds(30);

    // The interval of the refusal throttles in these tests. Each test makes a burst of refusals that must fall within one
    // interval, then waits for the interval to end: a long interval and short bursts keep the tests stable on a slow or
    // busy machine, where a handshake can take far longer than usual.
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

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
    public async Task Failed_handshakes_from_one_address_give_one_warning_and_a_count()
    {
        // Every failed handshake was a warning of its own: anyone who can reach the port could fill the log.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using KmipTlsListener listener = new(Options(serverCert), host.Engine, logs.CreateLogger<KmipTlsListener>()) { RefusalInterval = interval };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < 8; i++)
            {
                await FailHandshakeAsync(port);
            }

            await WaitForAsync(() => Closed("handshake-failed") >= 8, "the failed handshakes were not all closed");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the handshakes took longer than the log interval");
            CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 3003);
            Assert.Equal(LogLevel.Warning, warning.Level);
            Assert.Contains("127.0.0.1", warning.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3130);

            // Once the interval is over, the next connection of any client reports the 7 failures left out.
            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct); // every refusal so far is older than the interval
            await FailHandshakeAsync(port);
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3130), "the count was not reported");
            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3130);
            Assert.Equal(LogLevel.Warning, count.Level);
            Assert.Equal("7 more KMIP TLS handshakes from 127.0.0.1 failed: authentication failed", count.Message);
            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3003) == 2, "the next failure after the interval was not logged");
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Refused_connections_from_one_address_give_one_warning_and_a_count()
    {
        // Every connection refused at the handshake limit was a warning of its own.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.MaxPendingHandshakesPerAddress = 1;
        options.ClientHelloTimeout = TimeSpan.FromMinutes(2); // the silent connection holds its slot for the whole test
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>()) { RefusalInterval = interval };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        List<TcpClient> clients = [];
        try
        {
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < 11; i++)
            {
                TcpClient tcp = new();
                clients.Add(tcp);
                await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
            }

            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3122) >= 10, "the connections over the limit were not refused");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the connections took longer than the log interval");
            CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 3007);
            Assert.Equal(LogLevel.Warning, warning.Level);

            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct); // every refusal so far is older than the interval
            TcpClient late = new();
            clients.Add(late);
            await late.ConnectAsync(IPAddress.Loopback, port, Ct);
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3131), "the count was not reported");
            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3131);
            Assert.Equal(LogLevel.Warning, count.Level);
            Assert.Equal("9 more KMIP connections from 127.0.0.1 were refused: connection limit reached", count.Message);
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Failed_handshakes_from_many_addresses_share_one_warning_beyond_the_limit()
    {
        // Each address (each IPv6 /64) got its own warning, so a client with many networks still filled the log.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using KmipTlsListener listener = new(Options(serverCert), host.Engine, logs.CreateLogger<KmipTlsListener>())
        {
            RefusalInterval = interval,
            RefusalMaxAddresses = 2,
        };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            for (int a = 2; a < 8; a++)
            {
                if (!await FailHandshakeAsync(port, Address(a)))
                {
                    Assert.Skip("This system cannot use other loopback addresses than 127.0.0.1.");
                }
            }

            await WaitForAsync(() => Closed("handshake-failed") >= 6, "the failed handshakes were not all closed");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the handshakes took longer than the log interval");

            // Two addresses get a warning of their own, the third one for all the others.
            List<CollectingLoggerFactory.LogEntry> warnings = [.. logs.Entries.Where(e => e.EventId == 3003)];
            Assert.Equal(3, warnings.Count);
            Assert.All(warnings, w => Assert.Equal(LogLevel.Warning, w.Level));

            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct); // every refusal so far is older than the interval
            await FailHandshakeAsync(port);
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3130), "the count was not reported");
            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3130);
            Assert.Equal(LogLevel.Warning, count.Level);
            Assert.Equal("3 more KMIP TLS handshakes from (many clients) failed: authentication failed", count.Message);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task A_reload_that_changes_the_client_rules_takes_the_reserved_slots_from_known_addresses()
    {
        // The addresses of authenticated clients stayed known across a reload that removed or changed their rules.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.MaxPendingHandshakes = 4; // one slot reserved for known addresses
        options.MaxPendingHandshakesPerAddress = 4;
        options.ClientHelloTimeout = TimeSpan.FromMinutes(2); // the silent connections stay for the whole test
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        using X509Certificate2 client = pki.IssueClient("pg-tde-1");
        List<Socket> silent = [];
        try
        {
            await LocateAsync(client, port);
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3111), "the first connection was not closed");
            Assert.Single(logs.Entries, e => e.EventId == 3128);

            // A reload that changes nothing that decides a match keeps the address known.
            listener.Reload(Options(serverCert));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3132);

            // Three silent connections from an unknown address fill the slots for unknown addresses; the known client
            // still gets in through the reserved slot.
            if (!await TryOpenSilentAsync(silent, Address(2), port, 3))
            {
                Assert.Skip("This system cannot use other loopback addresses than 127.0.0.1.");
            }

            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3101) >= 4, "the silent connections were not accepted");
            await LocateAsync(client, port);
            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3111) >= 2, "the second connection was not closed");

            // A reload that changes the client rules forgets the address: the client now counts as unknown.
            KmipServerOptions changed = Options(serverCert);
            changed.ClientRules.Add(new KmipClientRule { Name = "other", Namespace = NamespaceId.Parse("pg-b"), SubjectCommonName = "pg-tde-2" });
            listener.Reload(changed);
            CollectingLoggerFactory.LogEntry forgotten = Assert.Single(logs.Entries, e => e.EventId == 3132);
            Assert.Equal(LogLevel.Debug, forgotten.Level);
            Assert.Contains(" 1 known client addresses forgotten", forgotten.Message, StringComparison.Ordinal);

            await Assert.ThrowsAnyAsync<Exception>(() => LocateAsync(client, port));
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3127 && e.Message.Contains("127.0.0.1", StringComparison.Ordinal)), "the client was not refused as unknown");

            // Disabling KMIP by a reload forgets the addresses too.
            listener.RefuseAllClients();
            Assert.Equal(2, logs.Entries.Count(e => e.EventId == 3132));
        }
        finally
        {
            silent.ForEach(s => s.Dispose());
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Connections_that_time_out_from_one_address_give_one_event_and_a_count()
    {
        // Every silent connection that timed out was an event of its own.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.ClientHelloTimeout = TimeSpan.FromMilliseconds(200);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>()) { RefusalInterval = interval };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            List<TcpClient> silent = [];
            try
            {
                for (int i = 0; i < 6; i++)
                {
                    TcpClient tcp = new();
                    silent.Add(tcp);
                    await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
                }

                await WaitForAsync(() => Closed("timeout") >= 6, "the silent connections did not all time out");
                Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the connections took longer than the log interval");
                CollectingLoggerFactory.LogEntry timedOut = Assert.Single(logs.Entries, e => e.EventId == 3004);
                Assert.Equal(LogLevel.Information, timedOut.Level);
                Assert.Contains("127.0.0.1", timedOut.Message, StringComparison.Ordinal);
                Assert.DoesNotContain(logs.Entries, e => e.EventId == 3133);
            }
            finally
            {
                silent.ForEach(c => c.Dispose());
            }

            // Once the interval is over, the next connection of any client reports the 5 timeouts left out.
            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct);
            using (TcpClient next = new())
            {
                await next.ConnectAsync(IPAddress.Loopback, port, Ct);
                await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3133), "the count was not reported");
            }

            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3133);
            Assert.Equal(LogLevel.Information, count.Level);
            Assert.Equal("5 more KMIP connections from 127.0.0.1 timed out", count.Message);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task A_client_hello_split_over_records_must_arrive_in_full_within_the_client_hello_timeout()
    {
        // The ClientHello wait ended with the first complete record: a client could send one small record and then
        // trickle the rest of the ClientHello, holding its handshake slot for the whole handshake timeout.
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

            // A complete record of 6 bytes: the handshake header of a 508-byte ClientHello and its first 2 bytes.
            byte[] firstRecord = [22, 3, 1, 0, 6, 1, 0, 1, 252, 3, 3];
            await stream.WriteAsync(firstRecord, Ct);
            await stream.FlushAsync(Ct);

            long start = Stopwatch.GetTimestamp();
            byte[] buffer = new byte[1];
            Exception? closed = await Record.ExceptionAsync(async () => Assert.Equal(0, await stream.ReadAsync(buffer, Ct).AsTask().WaitAsync(ClientTimeout, Ct)));
            Assert.True(closed is null or IOException, closed?.ToString());
            Assert.True(Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(30), "the connection was held past the ClientHello timeout");

            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3124), "the timeout was not logged");
            Assert.Contains(logs.Entries, e => e.EventId == 3124 && e.Message.Contains("client-hello", StringComparison.Ordinal));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3124 && e.Message.Contains("phase handshake", StringComparison.Ordinal));

            // A real client, whose ClientHello arrives at once, still connects.
            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await LocateAsync(client, port);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_client_hello_too_large_to_wait_for_is_refused_at_once(bool fragmented)
    {
        // A ClientHello that declared more than 16 KiB, or came in more than 32 KiB of 1-byte records, was handed to the
        // TLS handshake: an anonymous client held a handshake slot for the handshake timeout, not the ClientHello timeout.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.ClientHelloTimeout = TimeSpan.FromMinutes(2);
        options.HandshakeTimeout = TimeSpan.FromMinutes(2);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            using TcpClient tcp = new();
            await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
            NetworkStream stream = tcp.GetStream();
            List<byte> data = [];
            if (fragmented)
            {
                // The handshake header of a 10,000-byte ClientHello, then its body in 1-byte records: 6 bytes each.
                data.AddRange([22, 3, 1, 0, 4, 1, 0, 0x27, 0x10]);
                for (int i = 0; i < 6_000; i++)
                {
                    data.AddRange([22, 3, 1, 0, 1, 0]);
                }
            }
            else
            {
                // The handshake header of a 20,000-byte ClientHello.
                data.AddRange([22, 3, 1, 0, 4, 1, 0, 0x4e, 0x20]);
            }

            long start = Stopwatch.GetTimestamp();
            _ = await Record.ExceptionAsync(async () =>
            {
                await stream.WriteAsync(data.ToArray(), Ct);
                await stream.FlushAsync(Ct);
            });
            byte[] buffer = new byte[1];
            Exception? closed = await Record.ExceptionAsync(async () => Assert.Equal(0, await stream.ReadAsync(buffer, Ct).AsTask().WaitAsync(ClientTimeout, Ct)));
            Assert.True(closed is null or IOException, closed?.ToString());
            Assert.True(Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(30), "the connection was held instead of refused");

            await WaitForAsync(() => Closed("client-hello-too-large") == 1, "the connection was not closed as too large");
            CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 3003);
            Assert.Equal(LogLevel.Warning, warning.Level);
            Assert.Contains("127.0.0.1", warning.Message, StringComparison.Ordinal);
            Assert.EndsWith("failed: ClientHello larger than 16 KiB or spread over more than 32 KiB of records", warning.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3124);

            // A real client still connects.
            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await LocateAsync(client, port);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData(new byte[] { 23, 3, 3 })] // the start of an application data record
    [InlineData(new byte[] { 0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e, 0x31, 0x0d, 0x0a })] // "GET / HTTP/1.1"
    [InlineData(new byte[] { 22, 3, 1, 0, 100, 2, 0, 0, 96 })] // the start of a handshake record that is not a ClientHello
    public async Task Data_that_is_not_a_client_hello_is_refused_at_once(byte[] data)
    {
        // A first record that was not a handshake record went to the TLS handshake, which waited for the rest of it: the
        // connection held its handshake slot for the 10-second handshake timeout, not the 5-second ClientHello timeout.
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.ClientHelloTimeout = TimeSpan.FromMinutes(2);
        options.HandshakeTimeout = TimeSpan.FromMinutes(2);
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>());
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            Assert.True(await SendRawAsync(port, data));
            Assert.True(Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(30), "the connection was held instead of refused");

            await WaitForAsync(() => Closed("not-client-hello") == 1, "the connection was not closed as not a ClientHello");
            CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 3003);
            Assert.Equal(LogLevel.Warning, warning.Level);
            Assert.Contains("127.0.0.1", warning.Message, StringComparison.Ordinal);
            Assert.EndsWith("failed: data that is not a TLS ClientHello", warning.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3124);

            // A real client still connects.
            using X509Certificate2 client = pki.IssueClient("pg-tde-1");
            await LocateAsync(client, port);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task The_count_of_many_clients_names_the_reason_of_the_failures_it_counts()
    {
        // The handshake failures of all reasons shared one count for many clients, reported with the reason of whichever
        // failure came first: failed authentications were reported as too-large ClientHellos and the other way round.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using KmipTlsListener listener = new(Options(serverCert), host.Engine, logs.CreateLogger<KmipTlsListener>())
        {
            RefusalInterval = interval,
            RefusalMaxAddresses = 1,
        };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            // Two addresses send something that is not a ClientHello: one warning of its own, one for many clients.
            long start = Stopwatch.GetTimestamp();
            for (int a = 2; a < 4; a++)
            {
                if (!await SendRawAsync(port, [23, 3, 3], Address(a)))
                {
                    Assert.Skip("This system cannot use other loopback addresses than 127.0.0.1.");
                }
            }

            // Three more fail to authenticate: one warning of its own, one for many clients, and one only counted.
            for (int a = 4; a < 7; a++)
            {
                await FailHandshakeAsync(port, Address(a));
            }

            await WaitForAsync(() => Closed("not-client-hello") + Closed("handshake-failed") >= 5, "the connections were not all closed");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the connections took longer than the log interval");
            Assert.Equal(4, logs.Entries.Count(e => e.EventId == 3003));
            Assert.DoesNotContain(logs.Entries, e => e.EventId == 3130);

            // Once the interval is over, the next connection of any client reports the count with its own reason.
            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct);
            using (TcpClient next = new())
            {
                await next.ConnectAsync(IPAddress.Loopback, port, Ct);
                await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3130), "the count was not reported");
            }

            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3130);
            Assert.Equal(LogLevel.Warning, count.Level);
            Assert.Equal("1 more KMIP TLS handshakes from (many clients) failed: authentication failed", count.Message);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Too_large_client_hellos_from_one_address_give_one_warning_and_a_count()
    {
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using KmipTlsListener listener = new(Options(serverCert), host.Engine, logs.CreateLogger<KmipTlsListener>()) { RefusalInterval = interval };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < 5; i++)
            {
                using TcpClient tcp = new();
                await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
                await tcp.GetStream().WriteAsync(new byte[] { 22, 3, 1, 0, 4, 1, 0, 0x4e, 0x20 }, Ct);
                _ = await Record.ExceptionAsync(async () => await tcp.GetStream().ReadAsync(new byte[1], Ct).AsTask().WaitAsync(ClientTimeout, Ct));
            }

            await WaitForAsync(() => Closed("client-hello-too-large") >= 5, "the connections were not all closed");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the connections took longer than the log interval");
            Assert.Single(logs.Entries, e => e.EventId == 3003);

            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct);
            await FailHandshakeAsync(port); // the next connection of any client reports the count
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3130), "the count was not reported");
            CollectingLoggerFactory.LogEntry count = Assert.Single(logs.Entries, e => e.EventId == 3130);
            Assert.Equal("4 more KMIP TLS handshakes from 127.0.0.1 failed: ClientHello larger than 16 KiB or spread over more than 32 KiB of records", count.Message);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Connections_without_a_client_certificate_and_their_framing_errors_are_logged_once_per_address_and_counted()
    {
        // Without RequireClientCertificate anyone completes the handshake: bad TTLV gave one Information (3002) and one
        // Warning (3006) per connection.
        TimeSpan interval = Interval;
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        KmipServerOptions options = Options(serverCert);
        options.RequireClientCertificate = false;
        using KmipTlsListener listener = new(options, host.Engine, logs.CreateLogger<KmipTlsListener>()) { RefusalInterval = interval };
        await listener.StartAsync(Ct);
        int port = (await listener.Started.WaitAsync(ClientTimeout, Ct)).Port;

        try
        {
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < 6; i++)
            {
                await SendBadTtlvAsync(port);
            }

            await WaitForAsync(() => Closed("framing-error") >= 6, "the connections were not all closed");
            Assert.True(Stopwatch.GetElapsedTime(start) < interval, "the connections took longer than the log interval");
            CollectingLoggerFactory.LogEntry connected = Assert.Single(logs.Entries, e => e.EventId == 3002);
            Assert.Equal(LogLevel.Information, connected.Level);
            Assert.Contains("127.0.0.1", connected.Message, StringComparison.Ordinal);
            CollectingLoggerFactory.LogEntry framing = Assert.Single(logs.Entries, e => e.EventId == 3006);
            Assert.Equal(LogLevel.Warning, framing.Level);
            Assert.DoesNotContain(logs.Entries, e => e.EventId is 3134 or 3135);

            // Once the interval is over, the next connection of any client reports the 5 left out of each.
            await Task.Delay(interval + TimeSpan.FromMilliseconds(300), Ct);
            await SendBadTtlvAsync(port);
            await WaitForAsync(() => logs.Entries.Any(e => e.EventId == 3134) && logs.Entries.Any(e => e.EventId == 3135), "the counts were not reported");
            CollectingLoggerFactory.LogEntry connections = Assert.Single(logs.Entries, e => e.EventId == 3134);
            Assert.Equal(LogLevel.Information, connections.Level);
            Assert.Equal("5 more KMIP connections without a client certificate from 127.0.0.1", connections.Message);
            CollectingLoggerFactory.LogEntry errors = Assert.Single(logs.Entries, e => e.EventId == 3135);
            Assert.Equal(LogLevel.Warning, errors.Level);
            Assert.Equal("5 more KMIP framing errors from 127.0.0.1; connections closed", errors.Message);
            await WaitForAsync(() => logs.Entries.Count(e => e.EventId == 3006) == 2, "the next framing error after the interval was not logged");
            Assert.Equal(2, logs.Entries.Count(e => e.EventId == 3002));
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData(new byte[0], 5)]
    [InlineData(new byte[] { 22, 3, 1 }, 5)]
    [InlineData(new byte[] { 23, 3, 3 }, KmipTlsListener.NotClientHello)] // not a handshake record: refused at once
    [InlineData(new byte[] { 23 }, KmipTlsListener.NotClientHello)]
    [InlineData(new byte[] { 0x80, 0x2e, 1, 3, 1 }, KmipTlsListener.NotClientHello)] // an SSL 2.0 ClientHello
    [InlineData(new byte[] { 22, 3, 1, 0, 10, 1, 0, 0 }, 15)] // the rest of the first record
    [InlineData(new byte[] { 22, 3, 1, 0, 8, 1, 0, 0, 4, 9, 9, 9, 9 }, 0)] // one record with the whole ClientHello
    [InlineData(new byte[] { 22, 3, 1, 0, 6, 1, 0, 0, 10, 9, 9 }, 16)] // the ClientHello goes on in the next record
    [InlineData(new byte[] { 22, 3, 1, 0, 6, 1, 0, 0, 10, 9, 9, 22, 3, 1, 0, 8 }, 24)]
    [InlineData(new byte[] { 22, 3, 1, 0, 6, 1, 0, 0, 6, 9, 9, 22, 3, 1, 0, 4, 9, 9, 9, 9 }, 0)] // complete in two records
    [InlineData(new byte[] { 22, 3, 1, 0, 2, 1, 0, 22, 3, 1, 0, 2, 0, 4 }, 19)] // even the handshake header is split
    [InlineData(new byte[] { 22, 3, 1, 0, 6, 1, 0, 0, 10, 9, 9, 21, 3, 1, 0, 2 }, KmipTlsListener.NotClientHello)] // an alert
    [InlineData(new byte[] { 22, 3, 1, 0, 4, 2, 0, 1, 0 }, KmipTlsListener.NotClientHello)] // not a ClientHello
    [InlineData(new byte[] { 22, 3, 1, 0, 100, 2, 0, 0, 96 }, KmipTlsListener.NotClientHello)] // not a ClientHello, record incomplete
    [InlineData(new byte[] { 22, 3, 1, 0, 4, 1, 0, 64, 1 }, KmipTlsListener.ClientHelloTooLarge)] // larger than 16 KiB: refused
    [InlineData(new byte[] { 22, 3, 1, 0, 4, 1, 0, 64, 0 }, 14)] // exactly 16 KiB: waited for, in the next record
    [InlineData(new byte[] { 22, 3, 1, 64, 1 }, KmipTlsListener.NotClientHello)] // not a valid record
    [InlineData(new byte[] { 22, 3, 1, 0, 0 }, KmipTlsListener.NotClientHello)] // an empty record is not valid either
    [InlineData(new byte[] { 22, 3, 1, 0, 8, 1, 0, 0, 4, 9, 9, 9, 9, 23, 3, 3 }, 0)] // what follows a complete ClientHello is the handshake's
    public void The_client_hello_wait_follows_the_message_over_its_records(byte[] data, int needed)
        => Assert.Equal(needed, KmipTlsListener.ClientHelloBytesNeeded(data));

    private static IPAddress Address(int last) => new([127, 0, 0, (byte)last]);

    private int Closed(string cause) => logs.Entries.Count(e => e.EventId == 3111 && e.Message.Contains("(" + cause + ")", StringComparison.Ordinal));

    /// <summary>Connects without a client certificate, which the listener requires, so that the handshake fails.</summary>
    /// <returns><see langword="false"/> if the local address cannot be used.</returns>
    private static async Task<bool> FailHandshakeAsync(int port, IPAddress? local = null)
    {
        using TcpClient tcp = new(AddressFamily.InterNetwork);
        try
        {
            tcp.Client.Bind(new IPEndPoint(local ?? IPAddress.Loopback, 0));
        }
        catch (SocketException)
        {
            return false;
        }

        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(ClientTimeout);
        await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using SslStream ssl = new(tcp.GetStream(), false);
        _ = await Record.ExceptionAsync(async () =>
        {
            await ssl.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null },
                timeout.Token);

            // With TLS 1.3 the client learns of the refusal only when it reads.
            byte[] buffer = new byte[1];
            _ = await ssl.ReadAtLeastAsync(buffer, 1, throwOnEndOfStream: false, timeout.Token);
        });
        return true;
    }

    /// <summary>Sends raw bytes and waits until the listener closes the connection.</summary>
    /// <returns><see langword="false"/> if the local address cannot be used.</returns>
    private static async Task<bool> SendRawAsync(int port, byte[] data, IPAddress? local = null)
    {
        using TcpClient tcp = new(AddressFamily.InterNetwork);
        try
        {
            tcp.Client.Bind(new IPEndPoint(local ?? IPAddress.Loopback, 0));
        }
        catch (SocketException)
        {
            return false;
        }

        await tcp.ConnectAsync(IPAddress.Loopback, port, Ct);
        NetworkStream stream = tcp.GetStream();
        _ = await Record.ExceptionAsync(async () =>
        {
            await stream.WriteAsync(data, Ct);
            await stream.FlushAsync(Ct);
        });
        Exception? closed = await Record.ExceptionAsync(async () => Assert.Equal(0, await stream.ReadAsync(new byte[1], Ct).AsTask().WaitAsync(ClientTimeout, Ct)));
        Assert.True(closed is null or IOException, closed?.ToString());
        return true;
    }

    /// <summary>Completes the handshake without a client certificate and sends 8 bytes that are not a TTLV header.</summary>
    private static async Task SendBadTtlvAsync(int port)
    {
        using TcpClient tcp = new();
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(ClientTimeout);
        await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using SslStream ssl = new(tcp.GetStream(), false);
        await ssl.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null },
            timeout.Token);
        await ssl.WriteAsync(new byte[8], timeout.Token);
        await ssl.FlushAsync(timeout.Token);
        _ = await Record.ExceptionAsync(async () => _ = await ssl.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false, timeout.Token));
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

    private static async Task LocateAsync(X509Certificate2 client, int port)
    {
#pragma warning disable CA2000 // The SslStream owns the network stream; the socket closes with it.
        TcpClient tcp = new();
#pragma warning restore CA2000
        try
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            timeout.CancelAfter(ClientTimeout);
            await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            await using SslStream ssl = new(tcp.GetStream(), false);
            await ssl.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ClientCertificates = [client],
                    RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null,
                },
                timeout.Token);
            await ssl.WriteAsync(TtlvWriter.Encode(Request(KmipVersion.V14, [PgTdeLocate("x")])), timeout.Token);
            await ssl.FlushAsync(timeout.Token);
            byte[] response = (await TtlvFraming.ReadMessageAsync(ssl, 1024 * 1024, timeout.Token).AsTask().WaitAsync(ClientTimeout, Ct))!;
            Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(TtlvReader.Read(response)))));
        }
        finally
        {
            tcp.Dispose();
        }
    }

    private static async Task WaitForAsync(Func<bool> condition, string message)
    {
        long start = Stopwatch.GetTimestamp();
        while (!condition() && Stopwatch.GetElapsedTime(start) < EventDeadline)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(condition(), message);
    }

    private KmipServerOptions Options(X509Certificate2 serverCert)
    {
        KmipServerOptions options = new() { Address = IPAddress.Loopback, Port = 0, ServerCertificate = serverCert };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pg", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pg-tde-1" });
        return options;
    }
}
