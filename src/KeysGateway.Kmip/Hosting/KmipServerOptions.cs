using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Security;

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// Settings of the KMIP TLS listener.
/// </summary>
public sealed class KmipServerOptions
{
    /// <summary>Gets or sets the address to listen on. The default is any IPv6/IPv4 address.</summary>
    public IPAddress Address { get; set; } = IPAddress.IPv6Any;

    /// <summary>Gets or sets the TCP port. The default is 5696 (IANA-registered for KMIP). Use 0 for an ephemeral port.</summary>
    public int Port { get; set; } = 5696;

    /// <summary>Gets or sets the server certificate with its private key.</summary>
    public X509Certificate2? ServerCertificate { get; set; }

    /// <summary>Gets the intermediate CA certificates sent with the server certificate.</summary>
    public X509Certificate2Collection ServerCertificateChain { get; } = [];

    /// <summary>Gets the CA certificates trusted to issue client certificates (custom root trust; the OS store is not used).</summary>
    public X509Certificate2Collection TrustedClientRoots { get; } = [];

    /// <summary>Gets intermediate CA certificates that may appear in client chains.</summary>
    public X509Certificate2Collection ClientIntermediates { get; } = [];

    /// <summary>Gets or sets the client certificate revocation check mode. The default is <see cref="X509RevocationMode.NoCheck"/>; certificates named by the client's certificate are downloaded only with <see cref="X509RevocationMode.Online"/>.</summary>
    public X509RevocationMode RevocationMode { get; set; } = X509RevocationMode.NoCheck;

    /// <summary>
    /// Gets or sets a value indicating whether clients must present a certificate (default true). Without a
    /// certificate a client has no principal and every request is denied.
    /// </summary>
    public bool RequireClientCertificate { get; set; } = true;

    /// <summary>Gets or sets the allowed TLS versions (modern policy). The default is TLS 1.2 and 1.3.</summary>
#pragma warning disable CA5398 // Modern TLS policy: TLS 1.2 and 1.3 only, explicitly.
    public SslProtocols Protocols { get; set; } = SslProtocols.Tls12 | SslProtocols.Tls13;
#pragma warning restore CA5398

    /// <summary>Gets or sets the pepper for client-rule credential hashes (at least 32 bytes; required if any rule has a credential).</summary>
#pragma warning disable CA1819 // Configuration value, copied by the consumers.
    public byte[] CredentialPepper { get; set; } = [];
#pragma warning restore CA1819

    /// <summary>Gets the client rules: the first matching rule decides the principal.</summary>
    public IList<KmipClientRule> ClientRules { get; } = [];

    /// <summary>Gets or sets the maximum number of concurrent connections (default 256).</summary>
    public int MaxConnections { get; set; } = 256;

    /// <summary>Gets or sets the TLS handshake timeout (default 10 s).</summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets how many TLS handshakes may be in progress at once (separate from <see cref="MaxConnections"/>;
    /// default 256). Connections whose certificate matches no client rule stay in this pool until they close. A quarter
    /// of the pool is reserved for the source addresses of clients whose certificate matched a client rule in the last
    /// 24 hours; connections from other addresses share the rest.
    /// </summary>
    public int MaxPendingHandshakes { get; set; } = 256;

    /// <summary>
    /// Gets or sets how many TLS handshakes one remote address may have in progress at once (default 8). IPv6 addresses
    /// count per /64 network, the smallest block a single host is usually given.
    /// </summary>
    public int MaxPendingHandshakesPerAddress { get; set; } = 8;

    /// <summary>
    /// Gets or sets how long a new connection may take to send its whole ClientHello message, in all the TLS records it
    /// takes (default 5 s). Clients send it at once; a connection that stays silent, or sends only part of it, is closed
    /// early, so that such connections cannot hold the handshake slots for the whole <see cref="HandshakeTimeout"/>. A
    /// ClientHello larger than 16 KiB, or split into more than 32 KiB of records, is refused: the connection is closed
    /// at once.
    /// </summary>
    public TimeSpan ClientHelloTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Gets or sets the most batch items one request may carry; larger requests are refused (default 64).</summary>
    public int MaxBatchItems { get; set; } = 64;

    /// <summary>Gets or sets the largest response the server builds; a batch whose responses would exceed it gets Response Too Large.</summary>
    public int MaxResponseSize { get; set; } = 4 * 1024 * 1024;

    /// <summary>Gets or sets how long a connection may wait for the next request before it is closed (default 120 s).</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(120);

    /// <summary>Gets or sets how long a peer may take to send one complete message once it has started (default 30 s).</summary>
    public TimeSpan MessageReadTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Gets or sets the maximum request size in bytes (default 1 MiB).</summary>
    public int MaxMessageSize { get; set; } = 1024 * 1024;
}
