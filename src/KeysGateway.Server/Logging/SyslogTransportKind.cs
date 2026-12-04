namespace KeysGateway.Server.Logging;

/// <summary>The transports of the syslog output.</summary>
internal enum SyslogTransportKind
{
    /// <summary>RFC 5426: one RFC 5424 message per UDP datagram.</summary>
    Udp,

    /// <summary>RFC 6587 octet counting over plain TCP.</summary>
    Tcp,

    /// <summary>RFC 5425: octet counting over TLS.</summary>
    Tls,

    /// <summary>The local syslog socket (<c>/dev/log</c>): the traditional local format, one message per datagram.</summary>
    Local,
}
