namespace KeysGateway.Server.Configuration;

/// <summary>The Vault endpoint.</summary>
public sealed class VaultConfiguration
{
    /// <summary>Gets or sets a value indicating whether the Vault API runs.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Gets or sets the listen URL, for example <c>https://0.0.0.0:8200</c>. Production requires https.</summary>
    public string Url { get; set; } = "https://0.0.0.0:8200";

    /// <summary>Gets or sets the TLS certificate (PEM) path.</summary>
    public string? CertificatePath { get; set; }

    /// <summary>Gets or sets the TLS private key (PEM) path.</summary>
    public string? CertificateKeyPath { get; set; }

    /// <summary>Gets or sets the environment variable that holds the base64 token pepper (default KEYSGATEWAY_TOKEN_PEPPER).</summary>
    public string TokenPepperEnvironmentVariable { get; set; } = "KEYSGATEWAY_TOKEN_PEPPER";

    /// <summary>
    /// Gets or sets a file that holds the base64 token pepper. If set, the pepper is read from this file and
    /// <see cref="TokenPepperEnvironmentVariable"/> is ignored. A relative path is resolved against the content root.
    /// </summary>
    public string? TokenPepperFile { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of open connections to the Vault API (1 to 100000); the health endpoint on the
    /// Vault URL counts towards it. Connections beyond it are closed at once.
    /// </summary>
    public int MaxConnections { get; set; } = 1024;

    /// <summary>
    /// Gets or sets how many of <see cref="MaxConnections"/> one client address may hold (1 to 100000); an IPv6 address
    /// counts by its /64 network. Further connections from that address are closed at once.
    /// </summary>
    public int MaxConnectionsPerAddress { get; set; } = 64;

    /// <summary>Gets or sets how many requests of one token may be in progress at once (1 to 10000); further ones get 429.</summary>
    public int MaxConcurrentRequestsPerToken { get; set; } = 32;

    /// <summary>Gets the KV mounts.</summary>
    public List<MountConfiguration> Mounts { get; } = [];

    /// <summary>Gets the tokens.</summary>
    public List<TokenConfiguration> Tokens { get; } = [];
}
