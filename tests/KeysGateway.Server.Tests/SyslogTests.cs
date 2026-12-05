using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

using KeysGateway.Server.Logging;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>
/// The syslog output: RFC 5424 format, RFC 5426 (UDP), RFC 6587 octet counting (TCP) and RFC 5425 (TLS), against
/// listeners in the test.
/// </summary>
public sealed partial class SyslogTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-syslog-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> reported = [];
    private readonly CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

    public SyslogTests() => limit.CancelAfter(TimeSpan.FromSeconds(90));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Gets a token that ends the test if a listener waits too long.</summary>
    private CancellationToken T => limit.Token;

    [Theory]
    [InlineData(LogLevel.Critical, 2)]
    [InlineData(LogLevel.Error, 3)]
    [InlineData(LogLevel.Warning, 4)]
    [InlineData(LogLevel.Information, 6)]
    [InlineData(LogLevel.Debug, 7)]
    [InlineData(LogLevel.Trace, 7)]
    public void Levels_map_to_syslog_severities(LogLevel level, int severity) => Assert.Equal(severity, SyslogFormatter.Severity(level));

    [Fact]
    public void A_message_follows_the_RFC_5424_syntax()
    {
        SyslogFormatter formatter = new(new SyslogOptions { Facility = "local3", Hostname = "gw 1", AppName = "kg" }, 4242);
        DateTimeOffset time = new(2026, 3, 4, 5, 6, 7, 123, TimeSpan.FromHours(2));
        byte[] bytes = formatter.Format5424(new SyslogEntry(time, LogLevel.Warning, "KeysGateway.Test", new EventId(1234, "LogX"), "héllo"));

        Rfc5424 m = Rfc5424.Parse(bytes);
        Assert.Equal((19 * 8) + 4, m.Pri);
        Assert.Equal("2026-03-04T03:06:07.123000Z", m.Timestamp);
        Assert.Equal("gw_1", m.Hostname); // printable US-ASCII only
        Assert.Equal("kg", m.AppName);
        Assert.Equal("4242", m.ProcId);
        Assert.Equal("1234", m.MsgId);
        Assert.Equal("-", m.StructuredData);
        Assert.True(m.HasBom);
        Assert.Equal("KeysGateway.Test: héllo", m.Message);
    }

    [Fact]
    public void Structured_data_carries_the_category_and_escapes_values()
    {
        SyslogFormatter formatter = new(new SyslogOptions { EnterpriseNumber = 32473 }, 1);
        byte[] bytes = formatter.Format5424(new SyslogEntry(DateTimeOffset.UnixEpoch, LogLevel.Information, "A\"b]c\\d", new EventId(0, "Name"), "text"));

        Rfc5424 m = Rfc5424.Parse(bytes);
        Assert.Equal("-", m.MsgId); // no event ID
        Assert.Equal("[keysgateway@32473 category=\"A\\\"b\\]c\\\\d\" event=\"Name\"]", m.StructuredData);
        Assert.Equal("text", m.Message);
    }

    [Fact]
    public void A_long_message_is_truncated_on_a_character_boundary()
    {
        SyslogFormatter formatter = new(new SyslogOptions { MaxMessageSize = 480 }, 1);
        byte[] bytes = formatter.Format5424(new SyslogEntry(DateTimeOffset.UnixEpoch, LogLevel.Information, "c", default, new string('€', 400)));

        Assert.True(bytes.Length <= 480);
        Assert.True(bytes.Length > 470);
        Rfc5424 m = Rfc5424.Parse(bytes); // strict UTF-8: a cut sequence would throw
        Assert.All(m.Message[3..], c => Assert.Equal('€', c));
    }

    [Fact]
    public void The_local_format_is_the_traditional_one()
    {
        SyslogFormatter formatter = new(new SyslogOptions { Facility = "daemon", AppName = "kg" }, 77);
        string text = Encoding.UTF8.GetString(formatter.FormatLocal(new SyslogEntry(DateTimeOffset.UtcNow, LogLevel.Error, "Cat", default, "boom")));
        Assert.Matches(LocalFormat(), text);
        Assert.StartsWith("<27>", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Octet_counting_prefixes_the_length_in_bytes()
    {
        byte[] framed = SyslogFormatter.FrameOctetCounting(Encoding.UTF8.GetBytes("<14>1 x é"));
        Assert.Equal("10 <14>1 x é", Encoding.UTF8.GetString(framed));
    }

    [Fact]
    public async Task Udp_sends_one_message_per_datagram()
    {
        using UdpClient server = new(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
        using (ILoggerFactory loggers = Loggers(new() { ["Transport"] = "Udp", ["Host"] = "127.0.0.1", ["Port"] = Port(port) }))
        {
            loggers.CreateLogger("KeysGateway.Test").Log(LogLevel.Information, new EventId(42, "Hello"), "first", null, (s, _) => s);
            loggers.CreateLogger("KeysGateway.Test").Log(LogLevel.Error, new EventId(43), "second", null, (s, _) => s);

            Rfc5424 first = Rfc5424.Parse((await server.ReceiveAsync(T)).Buffer);
            Rfc5424 second = Rfc5424.Parse((await server.ReceiveAsync(T)).Buffer);
            Assert.Equal((3 * 8) + 6, first.Pri); // daemon.info
            Assert.Equal("42", first.MsgId);
            Assert.Equal("KeysGateway.Test: first", first.Message);
            Assert.Equal((3 * 8) + 3, second.Pri);
            Assert.Equal("KeysGateway.Test: second", second.Message);
        }

        Assert.Empty(reported);
    }

    [Fact]
    public async Task Tcp_frames_messages_by_octet_counting_and_applies_the_level_filter()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using ILoggerFactory loggers = Loggers(new() { ["Transport"] = "Tcp", ["Host"] = "127.0.0.1", ["Port"] = Port(port) }, syslogLevel: "Information");
            ILogger logger = loggers.CreateLogger("KeysGateway.Test");
            logger.Log(LogLevel.Debug, default, "filtered out", null, (s, _) => s);
            logger.Log(LogLevel.Information, default, "line one\nline two", null, (s, _) => s);
            logger.Log(LogLevel.Warning, default, "third", null, (s, _) => s);

            using TcpClient accepted = await listener.AcceptTcpClientAsync(T);
            Stream stream = accepted.GetStream();
            Rfc5424 a = Rfc5424.Parse(await ReadFrameAsync(stream));
            Rfc5424 b = Rfc5424.Parse(await ReadFrameAsync(stream));
            Assert.Equal("KeysGateway.Test: line one\nline two", a.Message);
            Assert.Equal("KeysGateway.Test: third", b.Message);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Tls_validates_the_server_certificate_against_the_configured_CA()
    {
        using TestPki pki = TestPki.Create();
        using X509Certificate2 issued = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using X509Certificate2 serverCert = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pkcs12, string.Empty), string.Empty);
        pki.ExportPem(dir, new Dictionary<string, X509Certificate2>(StringComparer.Ordinal));
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using ILoggerFactory loggers = Loggers(new()
            {
                ["Transport"] = "Tls", ["Host"] = "127.0.0.1", ["Port"] = Port(port), ["ServerName"] = "localhost", ["CaFile"] = Path.Combine(dir, "ca.pem"),
            });
            loggers.CreateLogger("KeysGateway.Test").Log(LogLevel.Information, new EventId(7), "over tls", null, (s, _) => s);

            using TcpClient accepted = await listener.AcceptTcpClientAsync(T);
            await using SslStream ssl = new(accepted.GetStream());
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = serverCert }, T);
            Rfc5424 m = Rfc5424.Parse(await ReadFrameAsync(ssl));
            Assert.Equal("KeysGateway.Test: over tls", m.Message);
            Assert.Equal("7", m.MsgId);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Tls_refuses_a_server_certificate_from_another_CA()
    {
        using TestPki trusted = TestPki.Create("Trusted");
        using TestPki other = TestPki.Create("Other");
        using X509Certificate2 issued = other.IssueServer(["localhost"], [IPAddress.Loopback]);
        using X509Certificate2 serverCert = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pkcs12, string.Empty), string.Empty);
        trusted.ExportPem(dir, new Dictionary<string, X509Certificate2>(StringComparer.Ordinal));
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using ILoggerFactory loggers = Loggers(new()
            {
                ["Transport"] = "Tls", ["Host"] = "127.0.0.1", ["Port"] = Port(port), ["ServerName"] = "localhost", ["CaFile"] = Path.Combine(dir, "ca.pem"),
            });
            loggers.CreateLogger("KeysGateway.Test").Log(LogLevel.Information, default, "must not arrive", null, (s, _) => s);

            using TcpClient accepted = await listener.AcceptTcpClientAsync(T);
            await using SslStream ssl = new(accepted.GetStream());
            Exception refused = await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = serverCert }, T);
                byte[] buffer = new byte[16];
                if (await ssl.ReadAsync(buffer, T) == 0)
                {
                    throw new IOException("closed");
                }
            });

            Assert.IsNotType<OperationCanceledException>(refused, exactMatch: false);
            await WaitUntilAsync(() => Reported().Any(r => r.Contains("tls://127.0.0.1", StringComparison.Ordinal)));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Messages_dropped_while_the_server_is_down_are_reported_when_it_returns()
    {
        int port;
        using (TcpListener probe = new(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        } // nothing listens: the sends fail and the queue fills

        using ILoggerFactory loggers = Loggers(new() { ["Transport"] = "Tcp", ["Host"] = "127.0.0.1", ["Port"] = Port(port), ["QueueCapacity"] = "2" });
        ILogger logger = loggers.CreateLogger("KeysGateway.Test");
        await WaitUntilAsync(() =>
        {
            logger.Log(LogLevel.Information, default, "early", null, (s, _) => s);
            return Reported().Count > 0;
        });
        foreach (string text in new[] { "m0", "m1", "m2", "m3", "m4" })
        {
            logger.Log(LogLevel.Information, default, text, null, (s, _) => s);
        }

        using TcpListener listener = new(IPAddress.Loopback, port);
        listener.Start();
        try
        {
            using TcpClient accepted = await listener.AcceptTcpClientAsync(T);
            Stream stream = accepted.GetStream();
            List<string> received = [];
            while (!received.Exists(m => m.EndsWith("m4", StringComparison.Ordinal)))
            {
                received.Add(Rfc5424.Parse(await ReadFrameAsync(stream)).Message);
            }

            Assert.Contains(received, m => m.Contains("dropped", StringComparison.Ordinal));
            Assert.DoesNotContain(received, m => m.EndsWith("m0", StringComparison.Ordinal));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task The_local_transport_writes_datagrams_to_the_socket()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix domain datagram sockets are not available on Windows.");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "log.sock");
        using Socket server = new(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        server.Bind(new UnixDomainSocketEndPoint(path));
        using (ILoggerFactory loggers = Loggers(new() { ["Transport"] = "Local", ["LocalSocketPath"] = path }))
        {
            loggers.CreateLogger("KeysGateway.Test").Log(LogLevel.Warning, default, "local", null, (s, _) => s);
            byte[] buffer = new byte[4096];
            int length = await server.ReceiveAsync(buffer, SocketFlags.None, T);
            string text = Encoding.UTF8.GetString(buffer, 0, length);
            Assert.Matches(LocalFormat(), text);
            Assert.EndsWith("KeysGateway.Test: local", text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("Transport", "Carrier", "Transport")]
    [InlineData("Facility", "local9", "Facility")]
    [InlineData("MaxMessageSize", "100", "MaxMessageSize")]
    [InlineData("CaFile", "ca.pem", "CaFile")]
    public void Invalid_settings_are_configuration_errors(string key, string value, string expected)
    {
        Dictionary<string, string?> settings = new(StringComparer.Ordinal) { ["Enabled"] = "true", ["Transport"] = "Udp", ["Host"] = "127.0.0.1", [key] = value };
        IReadOnlyList<string> errors = Configure(settings, new ServiceCollection());
        Assert.Contains(errors, e => e.Contains(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void A_network_transport_needs_a_host_and_nothing_is_added_while_disabled()
    {
        ServiceCollection services = new();
        Assert.Contains(Configure(new(StringComparer.Ordinal) { ["Enabled"] = "true", ["Transport"] = "Tcp" }, services), e => e.Contains("Host", StringComparison.Ordinal));
        Assert.Empty(Configure(new(StringComparer.Ordinal) { ["Transport"] = "Carrier" }, services));
        Assert.DoesNotContain(services, s => s.ServiceType == typeof(ILoggerProvider));
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        limit.Dispose();
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Queued_messages_are_sent_and_the_connection_closed_when_the_host_stops()
    {
        int port;
        using (TcpListener probe = new(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        } // nothing listens yet: the message waits in the queue

        // Registered through AddSyslog, as the server does: the container owns the provider.
        ServiceCollection services = new();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Trace));
        Assert.Empty(Configure(new() { ["Enabled"] = "true", ["Transport"] = "Tcp", ["Host"] = "127.0.0.1", ["Port"] = Port(port) }, services));
        ServiceProvider container = services.BuildServiceProvider();
        container.GetRequiredService<ILoggerFactory>().CreateLogger("KeysGateway.Test").LogWarning(new EventId(42), "queued while the server is down");
        await Task.Delay(300, Ct);

        Task<string> received = ReceiveUntilClosedAsync(port); // listens before it returns

        // Stopping the host disposes the provider: it sends what is queued (waiting up to 3 s), then closes the
        // connection. A provider the container does not dispose would keep the connection open.
        await container.DisposeAsync();

        string text = await received;
        Assert.Contains("queued while the server is down", text, StringComparison.Ordinal);
    }

    private static string Port(int port) => port.ToString(CultureInfo.InvariantCulture);

    private async Task<string> ReceiveUntilClosedAsync(int port)
    {
        using TcpListener listener = new(IPAddress.Loopback, port);
        listener.Start();
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(T);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using TcpClient accepted = await listener.AcceptTcpClientAsync(deadline.Token);
        using MemoryStream all = new();
        await accepted.GetStream().CopyToAsync(all, deadline.Token); // returns when the sender closes the connection
        return Encoding.UTF8.GetString(all.ToArray());
    }

    private static IReadOnlyList<string> Configure(Dictionary<string, string?> syslog, IServiceCollection services)
    {
        IConfiguration config = new ConfigurationBuilder()
            .AddInMemoryCollection(syslog.Select(s => KeyValuePair.Create(SyslogOptions.SectionName + ":" + s.Key, s.Value)))
            .Build();
        return new Builder(services).AddSyslog(config, TextWriter.Null);
    }

    private async Task<byte[]> ReadFrameAsync(Stream stream)
    {
        StringBuilder digits = new();
        byte[] one = new byte[1];
        while (true)
        {
            await stream.ReadExactlyAsync(one, T);
            if (one[0] == (byte)' ')
            {
                break;
            }

            Assert.InRange(one[0], (byte)'0', (byte)'9'); // MSG-LEN = NONZERO-DIGIT *DIGIT
            digits.Append((char)one[0]);
        }

        Assert.NotEqual('0', digits[0]);
        byte[] message = new byte[int.Parse(digits.ToString(), CultureInfo.InvariantCulture)];
        await stream.ReadExactlyAsync(message, T);
        return message;
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "timed out");
            await Task.Delay(50, Ct);
        }
    }

    [GeneratedRegex(@"^<\d{1,3}>[A-Z][a-z]{2} [ 1-3]\d \d{2}:\d{2}:\d{2} kg\[\d+\]: ", RegexOptions.None, 1000)]
    private static partial Regex LocalFormat();

    private List<string> Reported()
    {
        lock (reported)
        {
            return [.. reported];
        }
    }

    private ILoggerFactory Loggers(Dictionary<string, string?> syslog, string syslogLevel = "Trace")
    {
        syslog["Enabled"] = "true";
        syslog["AppName"] = "kg";
        List<string> errors = [];
        SyslogOptions options = new();
        IConfiguration config = new ConfigurationBuilder()
            .AddInMemoryCollection(syslog.Select(s => KeyValuePair.Create("Logging:Syslog:" + s.Key, s.Value)))
            .AddInMemoryCollection([KeyValuePair.Create<string, string?>("Logging:Syslog:LogLevel:Default", syslogLevel)])
            .Build();
        config.GetSection(SyslogOptions.SectionName).Bind(options);
#pragma warning disable CA2000 // the logger factory disposes the provider
        SyslogLoggerProvider provider = SyslogLogging.Create(
            options,
            line =>
            {
                lock (reported)
                {
                    reported.Add(line);
                }
            },
            TimeProvider.System,
            errors) ?? throw new InvalidOperationException(string.Join("; ", errors));
#pragma warning restore CA2000
        return LoggerFactory.Create(b =>
        {
            b.SetMinimumLevel(LogLevel.Trace);
            b.AddConfiguration(config.GetSection("Logging"));
            b.AddProvider(provider);
        });
    }

    private sealed class Builder(IServiceCollection services) : ILoggingBuilder
    {
        public IServiceCollection Services { get; } = services;
    }

    /// <summary>An RFC 5424 message split into its fields (section 6), checked against the ABNF.</summary>
    private sealed partial record Rfc5424(int Pri, string Timestamp, string Hostname, string AppName, string ProcId, string MsgId, string StructuredData, bool HasBom, string Message)
    {
        private static readonly UTF8Encoding Strict = new(false, throwOnInvalidBytes: true);

        public static Rfc5424 Parse(byte[] bytes)
        {
            int bom = Array.IndexOf(bytes, (byte)0xEF);
            bool hasBom = bom > 0 && bytes.Length >= bom + 3 && bytes[bom + 1] == 0xBB && bytes[bom + 2] == 0xBF;
            string header = Strict.GetString(bytes, 0, hasBom ? bom : bytes.Length);
            string message = hasBom ? Strict.GetString(bytes, bom + 3, bytes.Length - bom - 3) : string.Empty;
            Match m = Syntax().Match(header);
            Assert.True(m.Success, "not RFC 5424: " + header);
            int pri = int.Parse(m.Groups["pri"].Value, CultureInfo.InvariantCulture);
            Assert.InRange(pri, 0, 191);
            Assert.True(DateTimeOffset.TryParse(m.Groups["ts"].Value, CultureInfo.InvariantCulture, DateTimeStyles.None, out _));
            return new Rfc5424(pri, m.Groups["ts"].Value, m.Groups["host"].Value, m.Groups["app"].Value, m.Groups["proc"].Value, m.Groups["msgid"].Value, m.Groups["sd"].Value, hasBom, message);
        }

        // HEADER SP STRUCTURED-DATA SP; PRI "<" 1*3DIGIT ">", VERSION "1", TIMESTAMP with at most 6 fraction digits,
        // HOSTNAME 1*255, APP-NAME 1*48, PROCID 1*128, MSGID 1*32 PRINTUSASCII; SD-ELEMENT with escaped PARAM-VALUEs.
        [GeneratedRegex(
            """^<(?<pri>\d{1,3})>1 (?<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})) (?<host>[!-~]{1,255}) (?<app>[!-~]{1,48}) (?<proc>[!-~]{1,128}) (?<msgid>[!-~]{1,32}) (?<sd>-|(\[[^ =\]"]{1,32}( [^ =\]"]{1,32}="([^"\\\]]|\\["\\\]])*")*\])+) $""",
            RegexOptions.ExplicitCapture,
            1000)]
        private static partial Regex Syntax();
    }
}
