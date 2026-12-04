// fixed-text file: syslog protocol syntax (RFC 5424 and the traditional local format), not messages
using System.Globalization;
using System.Text;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Formats syslog messages: RFC 5424 for the network transports, and the traditional local format
/// (<c>&lt;PRI&gt;Mmm dd hh:mm:ss APP[PID]: MSG</c>, as the C library's <c>syslog(3)</c> writes it) for the local socket,
/// which every local daemon, journald included, parses.
/// </summary>
internal sealed class SyslogFormatter
{
    /// <summary>The smallest <see cref="SyslogOptions.MaxMessageSize"/>: every receiver must accept 480 bytes (RFC 5426).</summary>
    internal const int MinMessageSize = 480;

    /// <summary>The largest <see cref="SyslogOptions.MaxMessageSize"/> (fits a UDP datagram).</summary>
    internal const int MaxMessageSize = 65_000;

    private const string Nil = "-";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);
    private static readonly byte[] Bom = [0xEF, 0xBB, 0xBF];

    private static readonly Dictionary<string, int> Facilities = new(StringComparer.OrdinalIgnoreCase)
    {
        ["kern"] = 0, ["user"] = 1, ["mail"] = 2, ["daemon"] = 3, ["auth"] = 4, ["syslog"] = 5, ["lpr"] = 6, ["news"] = 7,
        ["uucp"] = 8, ["cron"] = 9, ["authpriv"] = 10, ["ftp"] = 11, ["ntp"] = 12, ["audit"] = 13, ["alert"] = 14, ["clock"] = 15,
        ["local0"] = 16, ["local1"] = 17, ["local2"] = 18, ["local3"] = 19, ["local4"] = 20, ["local5"] = 21, ["local6"] = 22, ["local7"] = 23,
    };

    private readonly int facility;
    private readonly string hostname;
    private readonly string appName;
    private readonly string procId;
    private readonly string? sdId;
    private readonly int maxSize;

    /// <summary>Initializes a new instance of the <see cref="SyslogFormatter"/> class.</summary>
    /// <param name="options">Validated options.</param>
    /// <param name="processId">The process ID (PROCID).</param>
    public SyslogFormatter(SyslogOptions options, int processId)
    {
        facility = Facilities[options.Facility];
        hostname = HeaderField(string.IsNullOrWhiteSpace(options.Hostname) ? Environment.MachineName : options.Hostname, 255);
        appName = HeaderField(options.AppName, 48);
        procId = processId.ToString(CultureInfo.InvariantCulture);
        sdId = options.EnterpriseNumber is { } pen ? "keysgateway@" + pen.ToString(CultureInfo.InvariantCulture) : null;
        maxSize = options.MaxMessageSize;
    }

    /// <summary>Gets the facility names, in code order.</summary>
    internal static IEnumerable<string> FacilityNames => Facilities.OrderBy(f => f.Value).Select(f => f.Key);

    /// <summary>Gets a value indicating whether a facility name is known.</summary>
    /// <param name="name">The name.</param>
    /// <returns><see langword="true"/> if known.</returns>
    internal static bool IsFacility(string? name) => name is not null && Facilities.ContainsKey(name);

    /// <summary>Maps a log level to a syslog severity (RFC 5424 section 6.2.1).</summary>
    /// <param name="level">The level.</param>
    /// <returns>The severity: Critical 2, Error 3, Warning 4, Information 6, Debug and Trace 7.</returns>
    internal static int Severity(LogLevel level) => level switch
    {
        LogLevel.Critical => 2,
        LogLevel.Error => 3,
        LogLevel.Warning => 4,
        LogLevel.Information => 6,
        _ => 7,
    };

    /// <summary>Formats an RFC 5424 message, truncated to the maximum size.</summary>
    /// <param name="entry">The event.</param>
    /// <returns>The message bytes (no framing).</returns>
    public byte[] Format5424(SyslogEntry entry)
    {
        StringBuilder header = new(128);
        header.Append('<').Append((facility * 8) + Severity(entry.Level)).Append(">1 ");
        header.Append(entry.Time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture)).Append(' ');
        header.Append(hostname).Append(' ').Append(appName).Append(' ').Append(procId).Append(' ');
        header.Append(entry.EventId.Id > 0 ? entry.EventId.Id.ToString(CultureInfo.InvariantCulture) : Nil).Append(' ');
        string text = entry.Text;
        if (sdId is null)
        {
            header.Append('-');
            text = entry.Category + ": " + text;
        }
        else
        {
            header.Append('[').Append(sdId).Append(" category=\"");
            AppendParamValue(header, entry.Category);
            header.Append('"');
            if (!string.IsNullOrEmpty(entry.EventId.Name))
            {
                header.Append(" event=\"");
                AppendParamValue(header, entry.EventId.Name);
                header.Append('"');
            }

            header.Append(']');
        }

        header.Append(' ');
        return Assemble(Utf8.GetBytes(header.ToString()), Bom, text);
    }

    /// <summary>Formats a message for the local socket, truncated to the maximum size.</summary>
    /// <param name="entry">The event.</param>
    /// <returns>The message bytes.</returns>
    public byte[] FormatLocal(SyslogEntry entry)
    {
        DateTime local = entry.Time.ToLocalTime().DateTime;
        string header = string.Create(
            CultureInfo.InvariantCulture,
            $"<{(facility * 8) + Severity(entry.Level)}>{local.ToString("MMM", CultureInfo.InvariantCulture)} {local.Day,2} {local:HH:mm:ss} {appName}[{procId}]: ");
        return Assemble(Utf8.GetBytes(header), [], entry.Category + ": " + entry.Text);
    }

    /// <summary>Frames a message for a stream transport by octet counting (RFC 5425 section 4.3, RFC 6587 section 3.4.1).</summary>
    /// <param name="message">The message.</param>
    /// <returns><c>MSG-LEN SP SYSLOG-MSG</c>.</returns>
    internal static byte[] FrameOctetCounting(byte[] message)
    {
        byte[] prefix = Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " ");
        byte[] framed = new byte[prefix.Length + message.Length];
        prefix.CopyTo(framed, 0);
        message.CopyTo(framed, prefix.Length);
        return framed;
    }

    // PRINTUSASCII (33-126) only; anything else becomes '_'. An empty value is the NILVALUE.
    private static string HeaderField(string value, int maxLength)
    {
        if (string.IsNullOrEmpty(value))
        {
            return Nil;
        }

        StringBuilder sb = new(Math.Min(value.Length, maxLength));
        foreach (char c in value)
        {
            if (sb.Length == maxLength)
            {
                break;
            }

            sb.Append(c is >= '!' and <= '~' ? c : '_');
        }

        return sb.ToString();
    }

    // RFC 5424 section 6.3.3: '"', '\' and ']' are escaped with a backslash.
    private static void AppendParamValue(StringBuilder sb, string value)
    {
        foreach (char c in value)
        {
            if (c is '"' or '\\' or ']')
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }
    }

    private byte[] Assemble(byte[] header, byte[] bom, string text)
    {
        int room = maxSize - header.Length - bom.Length;
        byte[] body = Utf8.GetBytes(text);
        int length = body.Length;
        if (length > room)
        {
            length = Math.Max(room, 0);
            while (length > 0 && (body[length] & 0xC0) == 0x80)
            {
                length--; // do not cut a UTF-8 sequence
            }
        }

        byte[] message = new byte[header.Length + bom.Length + length];
        header.CopyTo(message, 0);
        bom.CopyTo(message, header.Length);
        Array.Copy(body, 0, message, header.Length + bom.Length, length);
        return message;
    }
}
