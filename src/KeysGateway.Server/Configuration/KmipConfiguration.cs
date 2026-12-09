namespace KeysGateway.Server.Configuration;

/// <summary>The KMIP endpoint.</summary>
public sealed class KmipConfiguration
{
    /// <summary>Gets or sets a value indicating whether the KMIP listener runs.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Gets or sets the listen address (default any).</summary>
    public string Address { get; set; } = "::";

    /// <summary>Gets or sets the port (default 5696).</summary>
    public int Port { get; set; } = 5696;

    /// <summary>Gets or sets the server certificate (PEM) path.</summary>
    public string? CertificatePath { get; set; }

    /// <summary>Gets or sets the server private key (PEM) path.</summary>
    public string? CertificateKeyPath { get; set; }

    /// <summary>Gets the paths of CA certificates (PEM) trusted to issue client certificates.</summary>
    public List<string> TrustedClientCaPaths { get; } = [];

    /// <summary>Gets the client rules.</summary>
    public List<ClientRuleConfiguration> ClientRules { get; } = [];

    /// <summary>
    /// Gets or sets the environment variable holding the base64 pepper (at least 32 bytes) for client-rule credential
    /// hashes. Needed only if a rule has a credential. Default: the token pepper variable.
    /// </summary>
    public string CredentialPepperEnvironmentVariable { get; set; } = "KEYSGATEWAY_TOKEN_PEPPER";

    /// <summary>
    /// Gets or sets a file that holds the base64 pepper for client-rule credential hashes. If set, the pepper is read
    /// from this file and <see cref="CredentialPepperEnvironmentVariable"/> is ignored. A relative path is resolved
    /// against the content root.
    /// </summary>
    public string? CredentialPepperFile { get; set; }

    /// <summary>Gets or sets the maximum number of connections.</summary>
    public int MaxConnections { get; set; } = 256;

    /// <summary>
    /// Gets or sets how long, in seconds, a connection may wait for its next request before the gateway closes it
    /// (default 120). 0 turns the idle timeout off. Clients that hold one connection open and do not reconnect before
    /// a request, such as the MySQL KMIP keyring, need a value above their longest pause, or 0.
    /// </summary>
    public int IdleTimeoutSeconds { get; set; } = 120;

    /// <summary>
    /// Gets or sets the revocation check of client certificates: <c>NoCheck</c> (default), <c>Online</c> (fetches CRLs or
    /// OCSP responses named in the certificates) or <c>Offline</c> (the operating system's cached CRLs only). With
    /// Online or Offline, a certificate whose status cannot be determined is refused. Removing or pinning the client
    /// rule (CertificateSha256 / SpkiSha256) also revokes a client, and takes effect at the next request.
    /// </summary>
    public string RevocationMode { get; set; } = "NoCheck";
}
