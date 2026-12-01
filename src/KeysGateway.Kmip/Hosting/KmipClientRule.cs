using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Security;

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// Maps a client certificate to a principal. Every criterion that is set must match; at least one must be set.
/// Comparisons are exact and case-sensitive except DNS names and e-mail addresses (case-insensitive).
/// </summary>
public sealed class KmipClientRule
{
    /// <summary>Gets or sets the rule name, used as the principal identifier in audit records.</summary>
    public required string Name { get; set; }

    /// <summary>Gets or sets the namespace the client may access.</summary>
    public required NamespaceId Namespace { get; set; }

    /// <summary>Gets or sets the granted permissions.</summary>
    public GatewayPermissions Permissions { get; set; } = GatewayPermissions.DatabaseClient;

    /// <summary>Gets or sets the required subject common name.</summary>
    public string? SubjectCommonName { get; set; }

    /// <summary>Gets or sets a required DNS subject alternative name.</summary>
    public string? SanDns { get; set; }

    /// <summary>Gets or sets a required URI subject alternative name (for example a SPIFFE ID).</summary>
#pragma warning disable CA1056 // Matched as an exact string, as presented in the certificate.
    public string? SanUri { get; set; }
#pragma warning restore CA1056

    /// <summary>Gets or sets a required e-mail subject alternative name.</summary>
    public string? SanEmail { get; set; }

    /// <summary>Gets or sets the required issuer distinguished name (as formatted by .NET, for example "CN=Issuing CA, O=Example").</summary>
    public string? Issuer { get; set; }

    /// <summary>Gets or sets the required SHA-256 fingerprint of the whole certificate (hexadecimal).</summary>
    public string? CertificateSha256 { get; set; }

    /// <summary>
    /// Gets or sets the username the client must also present in the KMIP request header (a second factor on top of
    /// the certificate). Without it, header credentials are refused with Feature Not Supported.
    /// </summary>
    public string? CredentialUsername { get; set; }

    /// <summary>Gets or sets the stored password hash for <see cref="CredentialUsername"/> (see <c>KmipCredentialRequirement.Hash</c>).</summary>
    public string? CredentialPasswordHash { get; set; }

    /// <summary>Gets or sets the required SHA-256 fingerprint of the subject public key info (hexadecimal; survives renewal with the same key).</summary>
    public string? SpkiSha256 { get; set; }
}
