using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.TestUtilities;

/// <summary>
/// An in-memory test PKI: a root CA, an optional intermediate CA, and server and client certificates, generated
/// fresh for every test run. Test-only; nothing here is suitable for production.
/// </summary>
/// <remarks>
/// <para>Certificates are created with ECDSA P-256 by default (RSA 2048 on request) and SHA-256.</para>
/// <para>On Windows, SChannel cannot use ephemeral private keys, so every issued certificate is round-tripped
/// through PKCS#12 before it is returned. Certificates with private keys must be disposed by the caller.</para>
/// </remarks>
public sealed class TestPki : IDisposable
{
    private static readonly Oid ServerAuth = new("1.3.6.1.5.5.7.3.1", "Server Authentication");
    private static readonly Oid ClientAuth = new("1.3.6.1.5.5.7.3.2", "Client Authentication");
    private static readonly Oid CodeSigning = new("1.3.6.1.5.5.7.3.3", "Code Signing");

    private readonly bool useRsa;
    private long serial = 1;

    private TestPki(string name, bool useRsa, bool withIntermediate)
    {
        this.useRsa = useRsa;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Root = CreateCa($"CN={name} Root CA, O=KeysGateway Tests", null, now.AddDays(-30), now.AddYears(5), pathLength: 1);
        Issuer = withIntermediate
            ? CreateCa($"CN={name} Intermediate CA, O=KeysGateway Tests", Root, now.AddDays(-30), now.AddYears(4), pathLength: 0)
            : Root;
    }

    /// <summary>Gets the root CA certificate (with private key).</summary>
    public X509Certificate2 Root { get; }

    /// <summary>Gets the CA that issues end-entity certificates: the intermediate if there is one, otherwise the root.</summary>
    public X509Certificate2 Issuer { get; }

    /// <summary>Gets the root CA certificate without its private key, for trust configuration.</summary>
    public X509Certificate2 TrustAnchor => X509CertificateLoader.LoadCertificate(Root.RawData);

    /// <summary>Creates a new test PKI.</summary>
    /// <param name="name">A name used in the CA subjects.</param>
    /// <param name="useRsa">Use RSA 2048 instead of ECDSA P-256.</param>
    /// <param name="withIntermediate">Issue end-entity certificates from an intermediate CA.</param>
    /// <returns>The PKI.</returns>
    public static TestPki Create(string name = "KeysGateway Test", bool useRsa = false, bool withIntermediate = false)
        => new(name, useRsa, withIntermediate);

    /// <summary>Issues a TLS server certificate.</summary>
    /// <param name="dnsNames">The DNS names for the subject alternative name extension; the first is also the CN.</param>
    /// <param name="ipAddresses">IP addresses for the subject alternative name extension.</param>
    /// <param name="options">Validity and usage variations for negative tests.</param>
    /// <returns>The certificate with its private key.</returns>
    public X509Certificate2 IssueServer(IReadOnlyList<string> dnsNames, IReadOnlyList<IPAddress>? ipAddresses = null, CertificateOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(dnsNames);
        if (dnsNames.Count == 0)
        {
            throw new ArgumentException("At least one DNS name is required.", nameof(dnsNames));
        }

        SubjectAlternativeNameBuilder san = new();
        foreach (string dns in dnsNames)
        {
            san.AddDnsName(dns);
        }

        foreach (IPAddress ip in ipAddresses ?? [])
        {
            san.AddIpAddress(ip);
        }

        return IssueEndEntity($"CN={dnsNames[0]}, O=KeysGateway Tests", san, options?.Usage ?? ServerAuth, options);
    }

    /// <summary>Issues a TLS client certificate.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="sanUri">An optional URI subject alternative name, for example a SPIFFE ID.</param>
    /// <param name="sanEmail">An optional e-mail subject alternative name.</param>
    /// <param name="options">Validity and usage variations for negative tests.</param>
    /// <returns>The certificate with its private key.</returns>
    public X509Certificate2 IssueClient(string commonName, Uri? sanUri = null, string? sanEmail = null, CertificateOptions? options = null)
    {
        SubjectAlternativeNameBuilder san = new();
        bool any = false;
        if (sanUri is not null)
        {
            san.AddUri(sanUri);
            any = true;
        }

        if (sanEmail is not null)
        {
            san.AddEmailAddress(sanEmail);
            any = true;
        }

        return IssueEndEntity($"CN={commonName}, O=KeysGateway Tests", any ? san : null, options?.Usage ?? ClientAuth, options);
    }

    /// <summary>
    /// Writes the PKI as PEM files for external interoperability tools (PyKMIP, kmipclient, bao):
    /// <c>ca.pem</c> plus, for each named certificate, <c>{name}.pem</c> (certificate and issuing chain) and
    /// <c>{name}.key</c> (unencrypted PKCS#8 private key).
    /// </summary>
    /// <param name="directory">The output directory.</param>
    /// <param name="certificates">Named certificates with private keys.</param>
    public void ExportPem(string directory, IReadOnlyDictionary<string, X509Certificate2> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "ca.pem"), Root.ExportCertificatePem() + "\n");
        foreach ((string name, X509Certificate2 cert) in certificates)
        {
            string chain = cert.ExportCertificatePem() + "\n";
            if (!ReferenceEquals(Issuer, Root))
            {
                chain += Issuer.ExportCertificatePem() + "\n";
            }

            File.WriteAllText(Path.Combine(directory, name + ".pem"), chain);
            using AsymmetricAlgorithm key = (AsymmetricAlgorithm?)cert.GetECDsaPrivateKey() ?? cert.GetRSAPrivateKey()
                ?? throw new InvalidOperationException("The certificate has no private key.");
            string keyFile = Path.Combine(directory, name + ".key");
            File.WriteAllText(keyFile, key.ExportPkcs8PrivateKeyPem() + "\n");
            if (!OperatingSystem.IsWindows())
            {
                // Owner-only, as in a real deployment: the gateway warns about private key files others can read.
                File.SetUnixFileMode(keyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
    }

    /// <summary>Creates a certificate chain collection containing the intermediate CA, if any (for servers that send it).</summary>
    /// <returns>The intermediate certificates.</returns>
    public X509Certificate2Collection IntermediateCertificates()
    {
        X509Certificate2Collection collection = [];
        if (!ReferenceEquals(Issuer, Root))
        {
            collection.Add(X509CertificateLoader.LoadCertificate(Issuer.RawData));
        }

        return collection;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (!ReferenceEquals(Issuer, Root))
        {
            Issuer.Dispose();
        }

        Root.Dispose();
    }

    private static X509Certificate2 Reload(X509Certificate2 certificate)
    {
        // Persist through PKCS#12 so SChannel (Windows) can use the private key.
        byte[] pfx = certificate.Export(X509ContentType.Pkcs12, string.Empty);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, X509KeyStorageFlags.Exportable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
            certificate.Dispose();
        }
    }

    private X509Certificate2 CreateCa(string subject, X509Certificate2? issuer, DateTimeOffset notBefore, DateTimeOffset notAfter, int pathLength)
    {
        using AsymmetricAlgorithm key = NewKey();
        CertificateRequest request = NewRequest(subject, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (issuer is null)
        {
            return Reload(request.CreateSelfSigned(notBefore, notAfter));
        }

        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        using X509Certificate2 publicOnly = request.Create(issuer, notBefore, notAfter, NextSerial());
        return Reload(AttachKey(publicOnly, key));
    }

    private X509Certificate2 IssueEndEntity(string subject, SubjectAlternativeNameBuilder? san, Oid usage, CertificateOptions? options)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset notBefore = options?.NotBefore ?? now.AddMinutes(-5);
        DateTimeOffset notAfter = options?.NotAfter ?? now.AddDays(30);

        using AsymmetricAlgorithm key = NewKey();
        CertificateRequest request = NewRequest(subject, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            useRsa ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment : X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([usage], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));
        if (san is not null)
        {
            request.CertificateExtensions.Add(san.Build());
        }

        // The issuer must cover the requested validity; clamp so expired and not-yet-valid certificates can be issued.
        using X509Certificate2 publicOnly = request.Create(Issuer, notBefore, notAfter, NextSerial());
        return Reload(AttachKey(publicOnly, key));
    }

    private AsymmetricAlgorithm NewKey() => useRsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static CertificateRequest NewRequest(string subject, AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256),
        _ => throw new NotSupportedException(),
    };

    private static X509Certificate2 AttachKey(X509Certificate2 certificate, AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => certificate.CopyWithPrivateKey(rsa),
        ECDsa ecdsa => certificate.CopyWithPrivateKey(ecdsa),
        _ => throw new NotSupportedException(),
    };

    private byte[] NextSerial()
    {
        byte[] bytes = new byte[16];
        RandomNumberGenerator.Fill(bytes);
        bytes[0] &= 0x7F; // positive
        BitConverter.TryWriteBytes(bytes.AsSpan(8), Interlocked.Increment(ref serial));
        return bytes;
    }

    /// <summary>Variations of an end-entity certificate for negative tests.</summary>
    public sealed record CertificateOptions
    {
        /// <summary>Gets the start of validity (default: five minutes ago).</summary>
        public DateTimeOffset? NotBefore { get; init; }

        /// <summary>Gets the end of validity (default: 30 days from now).</summary>
        public DateTimeOffset? NotAfter { get; init; }

        /// <summary>Gets the extended key usage (default: server or client authentication as appropriate).</summary>
        public Oid? Usage { get; init; }

        /// <summary>Gets options for an expired certificate.</summary>
        public static CertificateOptions Expired => new() { NotBefore = DateTimeOffset.UtcNow.AddDays(-10), NotAfter = DateTimeOffset.UtcNow.AddDays(-1) };

        /// <summary>Gets options for a certificate that is not yet valid.</summary>
        public static CertificateOptions NotYetValid => new() { NotBefore = DateTimeOffset.UtcNow.AddDays(1), NotAfter = DateTimeOffset.UtcNow.AddDays(10) };

        /// <summary>Gets options for a certificate with the code-signing usage only (wrong EKU for TLS).</summary>
        public static CertificateOptions WrongUsage => new() { Usage = CodeSigning };
    }
}
