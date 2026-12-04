using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Security;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Translations;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

// Helpers are ordered by flow.
#pragma warning disable SA1204

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// Validates client certificates against configured trust anchors and maps them to principals with client rules.
/// </summary>
public sealed class ClientCertificateAuthenticator
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private readonly KmipServerOptions options;

    /// <summary>Initializes a new instance of the <see cref="ClientCertificateAuthenticator"/> class.</summary>
    /// <param name="options">The server options.</param>
    public ClientCertificateAuthenticator(KmipServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        foreach (KmipClientRule rule in options.ClientRules)
        {
            if (rule.SubjectCommonName is null && rule.SanDns is null && rule.SanUri is null && rule.SanEmail is null
                && rule.Issuer is null && rule.CertificateSha256 is null && rule.SpkiSha256 is null)
            {
                throw new ArgumentException(KmipMessages.ClientRuleHasNoCriteria.Filled(rule.Name), nameof(options));
            }

            // A blank criterion would match certificates that lack that field (for example no CN at all).
            if (new[] { rule.SubjectCommonName, rule.SanDns, rule.SanUri, rule.SanEmail, rule.Issuer, rule.CertificateSha256, rule.SpkiSha256 }.Any(v => v is not null && string.IsNullOrWhiteSpace(v)))
            {
                throw new ArgumentException(KmipMessages.ClientRuleHasEmptyCriterion.Filled(rule.Name), nameof(options));
            }

            if ((rule.CredentialUsername is null) != (rule.CredentialPasswordHash is null))
            {
                throw new ArgumentException(KmipMessages.ClientRuleCredentialIncomplete.Filled(rule.Name, nameof(KmipClientRule.CredentialUsername), nameof(KmipClientRule.CredentialPasswordHash)), nameof(options));
            }

            if (rule.CredentialUsername is not null)
            {
                // Validates the hash format and the pepper length.
                _ = new KeysGateway.Kmip.Server.KmipCredentialRequirement(rule.CredentialUsername, rule.CredentialPasswordHash!, options.CredentialPepper);
            }
        }

        this.options = options;
    }

    /// <summary>Gets the logger for chain validation and client-rule matching (Debug and Trace only).</summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>
    /// Validates the certificate chain with custom root trust only (no OS store, no downloads) and checks that the
    /// certificate may be used for client authentication.
    /// </summary>
    /// <param name="certificate">The client certificate.</param>
    /// <param name="presentedChain">Intermediates presented by the client, if any.</param>
    /// <returns><see langword="true"/> if the certificate is valid.</returns>
    public bool Validate(X509Certificate2 certificate, X509Chain? presentedChain)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (options.TrustedClientRoots.Count == 0)
        {
            if (Logger.IsEnabled(LogLevel.Debug))
            {
                Logger.LogNoTrustedRoots(certificate.Thumbprint, certificate.Subject);
            }

            return false; // no trust anchors configured: nothing is trusted
        }

        using X509Chain chain = new();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(options.TrustedClientRoots);
        chain.ChainPolicy.ExtraStore.AddRange(options.ClientIntermediates);
        if (presentedChain is not null)
        {
            foreach (X509ChainElement element in presentedChain.ChainElements)
            {
                if (!element.Certificate.RawDataMemory.Span.SequenceEqual(certificate.RawDataMemory.Span))
                {
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
            }
        }

        chain.ChainPolicy.RevocationMode = options.RevocationMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        // Downloads stay off (no AIA fetching of intermediates) except for Online revocation checks, which need to fetch
        // CRLs or OCSP responses; trust still comes from the configured roots only.
        chain.ChainPolicy.DisableCertificateDownloads = options.RevocationMode != X509RevocationMode.Online;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthOid));
        bool valid = chain.Build(certificate);
        if (Logger.IsEnabled(LogLevel.Debug))
        {
            if (valid)
            {
                Logger.LogChainValid(certificate.Thumbprint, certificate.Subject, options.RevocationMode);
            }
            else
            {
                string status = string.Join(",", chain.ChainStatus.Select(s => s.Status).Distinct());
                Logger.LogChainInvalid(certificate.Thumbprint, certificate.Subject, status, options.RevocationMode);
            }
        }

        return valid;
    }

    /// <summary>Returns the principal of the first matching client rule, or <see langword="null"/>.</summary>
    /// <param name="certificate">A validated client certificate.</param>
    /// <returns>The principal.</returns>
    public GatewayPrincipal? Authenticate(X509Certificate2 certificate) => Match(certificate)?.Principal;

    /// <summary>Returns the connection context for a validated client certificate.</summary>
    /// <param name="certificate">A validated client certificate.</param>
    /// <param name="remoteEndpoint">The remote endpoint.</param>
    /// <returns>The context; its principal is <see langword="null"/> if no rule matched.</returns>
    public KeysGateway.Kmip.Server.KmipConnectionContext CreateContext(X509Certificate2 certificate, string remoteEndpoint)
    {
        (GatewayPrincipal Principal, KmipClientRule Rule)? match = Match(certificate);
        if (match is not { } m)
        {
            return new(null, remoteEndpoint);
        }

        return new(m.Principal, remoteEndpoint)
        {
            Credential = m.Rule.CredentialUsername is { } user
                ? new KeysGateway.Kmip.Server.KmipCredentialRequirement(user, m.Rule.CredentialPasswordHash!, options.CredentialPepper)
                : null,
        };
    }

    private (GatewayPrincipal Principal, KmipClientRule Rule)? Match(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        string certSha = Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
        string spkiSha = Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
        string? cn = CommonName(certificate);
        (List<string> dns, List<string> uris, List<string> emails) = SubjectAlternativeNames(certificate);

        foreach (KmipClientRule rule in options.ClientRules)
        {
            bool[] criteria =
            [
                rule.SubjectCommonName is null || string.Equals(rule.SubjectCommonName, cn, StringComparison.Ordinal),
                rule.SanDns is null || dns.Contains(rule.SanDns, StringComparer.OrdinalIgnoreCase),
                rule.SanUri is null || uris.Contains(rule.SanUri, StringComparer.Ordinal),
                rule.SanEmail is null || emails.Contains(rule.SanEmail, StringComparer.OrdinalIgnoreCase),
                rule.Issuer is null || string.Equals(rule.Issuer, certificate.Issuer, StringComparison.Ordinal),
                rule.CertificateSha256 is null || string.Equals(Normalize(rule.CertificateSha256), certSha, StringComparison.Ordinal),
                rule.SpkiSha256 is null || string.Equals(Normalize(rule.SpkiSha256), spkiSha, StringComparison.Ordinal),
            ];
            if (criteria.All(c => c))
            {
                GatewayPrincipal principal = new(rule.Name, rule.Namespace, rule.Permissions, rule.CredentialUsername is null ? "mtls" : "mtls+password");
                if (Logger.IsEnabled(LogLevel.Debug))
                {
                    Logger.LogClientRuleMatched(certificate.Thumbprint, rule.Name, CriteriaNames(rule, _ => true), rule.Namespace.Value, principal.AuthenticationMethod);
                }

                return (principal, rule);
            }

            if (Logger.IsEnabled(LogLevel.Trace))
            {
                Logger.LogClientRuleMismatch(rule.Name, certificate.Thumbprint, CriteriaNames(rule, i => !criteria[i]));
            }
        }

        if (Logger.IsEnabled(LogLevel.Debug))
        {
            Logger.LogClientRuleNoMatch(
                certificate.Thumbprint,
                options.ClientRules.Count,
                KmipHandlerLog.Value(cn),
                KmipHandlerLog.List(dns),
                KmipHandlerLog.List(uris),
                KmipHandlerLog.List(emails),
                certificate.Issuer,
                certSha,
                spkiSha);
        }

        return null;
    }

    // The option names of the rule's criteria, filtered by their position (as in Match).
    private static string CriteriaNames(KmipClientRule rule, Func<int, bool> include)
    {
        (string Name, bool Set)[] all =
        [
            (nameof(KmipClientRule.SubjectCommonName), rule.SubjectCommonName is not null),
            (nameof(KmipClientRule.SanDns), rule.SanDns is not null),
            (nameof(KmipClientRule.SanUri), rule.SanUri is not null),
            (nameof(KmipClientRule.SanEmail), rule.SanEmail is not null),
            (nameof(KmipClientRule.Issuer), rule.Issuer is not null),
            (nameof(KmipClientRule.CertificateSha256), rule.CertificateSha256 is not null),
            (nameof(KmipClientRule.SpkiSha256), rule.SpkiSha256 is not null),
        ];
        return string.Join(",", all.Where((c, i) => c.Set && include(i)).Select(c => c.Name));
    }

    // The subject's CN attribute (OID 2.5.4.3) only. GetNameInfo(SimpleName) falls back to OU, O, e-mail and SAN
    // entries when there is no CN, so a certificate without a CN could match a CN rule. Several
    // CNs are ambiguous and match no CN rule.
    private static string? CommonName(X509Certificate2 certificate)
    {
        string? found = null;
        foreach (X500RelativeDistinguishedName rdn in certificate.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements || !string.Equals(rdn.GetSingleElementType().Value, "2.5.4.3", StringComparison.Ordinal))
            {
                continue;
            }

            if (found is not null)
            {
                return null;
            }

            found = rdn.GetSingleElementValue();
        }

        return found;
    }

    private static string Normalize(string hex) => hex.Replace(":", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    private static (List<string> Dns, List<string> Uris, List<string> Emails) SubjectAlternativeNames(X509Certificate2 certificate)
    {
        List<string> dns = [], uris = [], emails = [];
        X509Extension? ext = certificate.Extensions["2.5.29.17"];
        if (ext is null)
        {
            return (dns, uris, emails);
        }

        try
        {
            AsnReader reader = new(ext.RawData, AsnEncodingRules.DER);
            AsnReader sequence = reader.ReadSequence();
            while (sequence.HasData)
            {
                Asn1Tag tag = sequence.PeekTag();
                if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue is 1 or 2 or 6)
                {
                    string value = sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                    List<string> target = tag.TagValue switch
                    {
                        1 => emails,
                        2 => dns,
                        _ => uris,
                    };
                    target.Add(value);
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }
        }
        catch (AsnContentException)
        {
            // A malformed SAN extension matches no SAN criteria.
        }

        return (dns, uris, emails);
    }
}
