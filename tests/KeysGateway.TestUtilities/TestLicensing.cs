using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.TestUtilities;

/// <summary>
/// Makes licence keys for tests: an in-memory ECDSA P-256 root, signers and a second root are generated for each
/// instance, and nothing is written to disk. Test-only; the keys are not accepted by the production trust anchors.
/// </summary>
public sealed class TestLicensing : IDisposable
{
    private const string SignerEku = "2.25.188026023633945711327794298033842712523";

    private readonly List<IDisposable> disposables = [];
    private readonly X509Certificate2 root;
    private readonly Dictionary<TestSigner, (X509Certificate2 Certificate, ECDsa Key)> signers = [];

    /// <summary>Creates the test roots and signers.</summary>
    public TestLicensing()
    {
        (root, ECDsa rootKey) = CreateRoot("CN=KeysGateway Test Licensing Root");
        (X509Certificate2 otherRoot, ECDsa otherRootKey) = CreateRoot("CN=KeysGateway Other Test Root");
        signers[TestSigner.Valid] = CreateSigner(root, rootKey, "CN=Test Signer", withEku: true);
        signers[TestSigner.WithoutEku] = CreateSigner(root, rootKey, "CN=Test Signer Without EKU", withEku: false);
        signers[TestSigner.OtherRoot] = CreateSigner(otherRoot, otherRootKey, "CN=Test Signer Of Other Root", withEku: true);
        Policy = BuildPolicy();
    }

    /// <summary>Gets the policy that trusts the test root and requires the licence EKU.</summary>
    public LicenseTrustPolicy Policy { get; }

    /// <summary>Creates licence data; the defaults make a valid internal-server key for KeysGateway.</summary>
    /// <param name="type">The licence type ID.</param>
    /// <param name="product">The product ID.</param>
    /// <param name="seats">The seats.</param>
    /// <param name="expiration">The expiration date, if any.</param>
    /// <param name="cooldownDays">The grace period in days, if any.</param>
    /// <param name="updateEnd">The update eligibility end date, if any.</param>
    /// <param name="releaseDateLimit">The release date limit, if any.</param>
    /// <param name="minimumMajor">The minimum major version, if any.</param>
    /// <param name="majorLimit">The major version limit (exclusive), if any.</param>
    /// <param name="evaluation">Whether this is an evaluation licence.</param>
    /// <param name="licensee">The licensee name.</param>
    /// <param name="orderInformation">The order information, if any.</param>
    /// <param name="licenseId">The licence ID.</param>
    /// <param name="issueDate">The issue date; 2027-01-10 when not given.</param>
    /// <returns>The data.</returns>
    public static LicenseData Data(
        int type = 1,
        int product = 1,
        int seats = 5,
        DateOnly? expiration = null,
        int? cooldownDays = null,
        DateOnly? updateEnd = null,
        DateOnly? releaseDateLimit = null,
        int? minimumMajor = null,
        int? majorLimit = null,
        bool evaluation = false,
        string licensee = "Test Licensee Ltd.",
        string? orderInformation = null,
        ulong licenseId = 1001,
        DateOnly? issueDate = null) => new()
    {
        IsEvaluation = evaluation,
        ProductId = product,
        LicenseTypeId = type,
        LicenseId = licenseId,
        IssueDate = issueDate ?? new DateOnly(2027, 1, 10),
        Seats = seats,
        LicenseeName = licensee,
        ExpirationDate = expiration,
        CooldownDays = cooldownDays,
        UpdateEligibilityEndDate = updateEnd,
        EligibleReleaseDateLimit = releaseDateLimit,
        MinimumMajorVersion = minimumMajor,
        MajorVersionLimit = majorLimit,
        OrderInformation = orderInformation,
    };

    /// <summary>Builds a policy like <see cref="Policy"/> that also revokes the given licence IDs.</summary>
    /// <param name="licenseIds">The IDs to revoke.</param>
    /// <returns>The policy.</returns>
    public LicenseTrustPolicy PolicyRevoking(params ulong[] licenseIds) => BuildPolicy(licenseIds);

    /// <summary>Makes a licence key and returns its text.</summary>
    /// <param name="data">The licence data.</param>
    /// <param name="signer">Which signer signs it.</param>
    /// <param name="format">The text layout; a single line when <see langword="null"/>.</param>
    /// <returns>The key text.</returns>
    public string Mint(LicenseData data, TestSigner signer = TestSigner.Valid, LicenseKeyTextFormat? format = null)
    {
        (X509Certificate2 certificate, ECDsa key) = signers[signer];
        UnsignedLicenseKey unsigned = UnsignedLicenseKey.Create(data, SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, certificate);
        byte[] signature = key.SignData(unsigned.DataToSign.Span, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return LicenseKeyText.Encode(unsigned.Complete(signature), format);
    }

    /// <summary>Disposes the certificates and keys.</summary>
    public void Dispose()
    {
        foreach (IDisposable disposable in disposables)
        {
            disposable.Dispose();
        }

        disposables.Clear();
    }

    private LicenseTrustPolicy BuildPolicy(ulong[]? revoked = null)
    {
        LicenseTrustPolicyBuilder builder = new LicenseTrustPolicyBuilder()
            .AddRoot(root)
            .RequireSignerEku(SignerEku);
        if (revoked is { Length: > 0 })
        {
            builder.Revoke(revoked);
        }

        return builder.Build();
    }

    private (X509Certificate2 Certificate, ECDsa Key) CreateRoot(string subject)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        disposables.Add(key);
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using X509Certificate2 full = request.CreateSelfSigned(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2060, 1, 1, 0, 0, 0, TimeSpan.Zero));
        X509Certificate2 publicPart = X509CertificateLoader.LoadCertificate(full.RawData);
        disposables.Add(publicPart);
        return (publicPart, key);
    }

    private (X509Certificate2 Certificate, ECDsa Key) CreateSigner(X509Certificate2 issuer, ECDsa issuerKey, string subject, bool withEku)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        disposables.Add(key);
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        if (withEku)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(SignerEku)], true));
        }

        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[0] |= 1;
        using X509Certificate2 publicOnly = request.Create(
            issuer.SubjectName,
            X509SignatureGenerator.CreateForECDsa(issuerKey),
            new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2059, 1, 1, 0, 0, 0, TimeSpan.Zero),
            serial);
        X509Certificate2 withKey = publicOnly.CopyWithPrivateKey(key);
        disposables.Add(withKey);
        return (withKey, key);
    }
}
