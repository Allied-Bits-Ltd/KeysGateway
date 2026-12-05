namespace KeysGateway.Server.Logging;

/// <summary>
/// Settings of the syslog output, bound from <c>Logging:Syslog</c>. The level and category filters are the standard
/// ones under <c>Logging:Syslog:LogLevel</c>.
/// </summary>
internal sealed class SyslogOptions
{
    /// <summary>The configuration section.</summary>
    public const string SectionName = "Logging:Syslog"; // fixed text: configuration path

    /// <summary>The default UDP and TCP port.</summary>
    public const int DefaultPort = 514;

    /// <summary>The default TLS port (RFC 5425).</summary>
    public const int DefaultTlsPort = 6514;

    /// <summary>Gets or sets a value indicating whether log messages are sent to syslog. Off by default.</summary>
    public bool Enabled { get; set; }

    /// <summary>Gets or sets the transport: <c>Udp</c> (default), <c>Tcp</c>, <c>Tls</c> or <c>Local</c>.</summary>
    public string Transport { get; set; } = nameof(SyslogTransportKind.Udp);

    /// <summary>Gets or sets the host name or IP address of the syslog server (Udp, Tcp and Tls).</summary>
    public string? Host { get; set; }

    /// <summary>Gets or sets the port, or 0 for the default (514; 6514 for Tls).</summary>
    public int Port { get; set; }

    /// <summary>Gets or sets the path of the local syslog socket (Local transport).</summary>
    public string LocalSocketPath { get; set; } = "/dev/log";

    /// <summary>Gets or sets the facility name: <c>kern</c>, <c>user</c>, <c>daemon</c> (default), <c>auth</c>, <c>local0</c>-<c>local7</c> and so on.</summary>
    public string Facility { get; set; } = "daemon";

    /// <summary>Gets or sets the APP-NAME field.</summary>
    public string AppName { get; set; } = "keysgateway";

    /// <summary>Gets or sets the HOSTNAME field, or <see langword="null"/> for the machine name.</summary>
    public string? Hostname { get; set; }

    /// <summary>
    /// Gets or sets the IANA private enterprise number for structured data. With it set, each message carries
    /// <c>[keysgateway@{number} category="..." event="..."]</c>; without it, the category starts the message text.
    /// </summary>
    public int? EnterpriseNumber { get; set; }

    /// <summary>Gets or sets the largest message, in bytes, including the header; longer messages are truncated.</summary>
    public int MaxMessageSize { get; set; } = 2048;

    /// <summary>Gets or sets how many messages wait while the server is slow or unreachable; the oldest are dropped first.</summary>
    public int QueueCapacity { get; set; } = 10_000;

    /// <summary>Gets or sets the PEM file of the CA certificates that the syslog server's certificate must chain to (Tls), or <see langword="null"/> for the system trust store.</summary>
    public string? CaFile { get; set; }

    /// <summary>Gets or sets the name the server certificate must carry (Tls), or <see langword="null"/> for <see cref="Host"/>.</summary>
    public string? ServerName { get; set; }

    /// <summary>Gets or sets the PEM client certificate for mutual TLS (Tls, optional).</summary>
    public string? ClientCertificatePath { get; set; }

    /// <summary>Gets or sets the PEM private key of <see cref="ClientCertificatePath"/>.</summary>
    public string? ClientCertificateKeyPath { get; set; }

    /// <summary>Gets or sets a value indicating whether the revocation of the server certificate is checked online (Tls).</summary>
    public bool CheckCertificateRevocation { get; set; }
}
