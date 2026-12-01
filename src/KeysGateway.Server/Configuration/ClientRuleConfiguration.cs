namespace KeysGateway.Server.Configuration;

/// <summary>A KMIP client rule (see <c>KmipClientRule</c>).</summary>
public sealed class ClientRuleConfiguration
{
    /// <summary>Gets or sets the rule name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets the namespace.</summary>
    public string Namespace { get; set; } = string.Empty;

    /// <summary>Gets the permissions (names of <c>GatewayPermissions</c>); default DatabaseClient.</summary>
    public List<string> Permissions { get; } = [];

    /// <summary>Gets or sets the required subject common name.</summary>
    public string? SubjectCommonName { get; set; }

    /// <summary>Gets or sets the required DNS SAN.</summary>
    public string? SanDns { get; set; }

    /// <summary>Gets or sets the required URI SAN.</summary>
    public string? SanUri { get; set; }

    /// <summary>Gets or sets the required e-mail SAN.</summary>
    public string? SanEmail { get; set; }

    /// <summary>Gets or sets the required issuer.</summary>
    public string? Issuer { get; set; }

    /// <summary>Gets or sets the required certificate SHA-256 fingerprint.</summary>
    public string? CertificateSha256 { get; set; }

    /// <summary>
    /// Gets or sets a username the client must also send as a KMIP header credential (a second factor on top of the
    /// certificate, for clients such as the SecureBlackbox KMIPClient that always send one).
    /// </summary>
    public string? CredentialUsername { get; set; }

    /// <summary>Gets or sets the password hash for <see cref="CredentialUsername"/> (from <c>kmip-credential create</c>).</summary>
    public string? CredentialPasswordHash { get; set; }

    /// <summary>Gets or sets the required SPKI SHA-256 fingerprint.</summary>
    public string? SpkiSha256 { get; set; }
}
