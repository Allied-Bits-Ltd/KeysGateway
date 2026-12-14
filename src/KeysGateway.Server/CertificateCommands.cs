using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// <c>cert create --out-dir dir [--host name-or-ip]... [--client name] [--days n] [--ca-key file]</c>: makes certificates
/// for a trial installation. It creates a certificate authority, a server certificate signed by it (for the given
/// names, <c>localhost</c> and the loopback addresses) and a client certificate signed by it, as PEM files: <c>ca.pem</c>,
/// <c>server.pem</c>, <c>server.key</c>, <c>client.pem</c> and <c>client.key</c>. Keys are ECDSA P-256. Nothing is
/// overwritten. The authority's private key is not kept unless <c>--ca-key</c> names a file for it: whoever has it can
/// make client certificates that the gateway trusts. The messages name files and certificates, never a key.
/// </summary>
internal static partial class CertificateCommands
{
    public const int Ok = 0;
    public const int Usage = 2;
    public const string DefaultClientName = "kmip-client";
    public const int DefaultDays = 365;
    public const int MaxDays = 3650;

    private const int MinimumAuthorityDays = 1825;
    private static readonly string[] AlwaysNamed = ["localhost", "127.0.0.1", "::1"];

    /// <summary>The names of the files <c>cert create</c> writes into the output directory.</summary>
    public static IReadOnlyList<string> FileNames { get; } = ["ca.pem", "server.pem", "server.key", "client.pem", "client.key"];

    /// <summary>Runs a certificate command.</summary>
    /// <param name="args">The command line.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code, or <see langword="null"/> if <paramref name="args"/> is not a certificate command.</returns>
    public static int? TryRun(string[] args, TextWriter output, TextWriter error)
    {
        if (args.Length == 0 || args[0] != "cert")
        {
            return null;
        }

        if (args.Length < 2 || args[1] != "create")
        {
            error.WriteLine(ServerMessages.CredentialUsage.Filled(CommandLines.CertCreateUsage));
            return Usage;
        }

        return Create(args[2..], output, error);
    }

    private static int Create(string[] args, TextWriter output, TextWriter error)
    {
        string? outDirectory = null;
        string? caKeyFile = null;
        string clientName = DefaultClientName;
        int days = DefaultDays;
        List<string> hosts = [];
        int index = 0;
        while (index < args.Length)
        {
            string option = args[index++];
            if (option is not ("--out-dir" or "--host" or "--client" or "--days" or "--ca-key"))
            {
                error.WriteLine(ServerMessages.CertUnknownOption.Filled(option, CommandLines.CertCreateUsage));
                return Usage;
            }

            if (index >= args.Length)
            {
                error.WriteLine(ServerMessages.CredentialOptionNeedsValue.Filled(option));
                return Usage;
            }

            string value = args[index++];
            switch (option)
            {
                case "--out-dir":
                    outDirectory = value;
                    break;
                case "--ca-key":
                    caKeyFile = value;
                    break;
                case "--client":
                    clientName = value;
                    break;
                case "--host":
                    hosts.Add(value);
                    break;
                default:
                    if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out days) || days < 1 || days > MaxDays)
                    {
                        error.WriteLine(ServerMessages.CertDaysInvalid.Filled(value, MaxDays.ToString(CultureInfo.InvariantCulture)));
                        return Usage;
                    }

                    break;
            }
        }

        if (outDirectory is null)
        {
            error.WriteLine(ServerMessages.CredentialUsage.Filled(CommandLines.CertCreateUsage));
            return Usage;
        }

        if (!ClientNamePattern().IsMatch(clientName))
        {
            error.WriteLine(ServerMessages.CertClientNameInvalid.Filled(clientName));
            return Usage;
        }

        // The given names first (the first one is the subject), then the ones that are always there; no name twice.
        List<string> names = [];
        foreach (string host in hosts.Concat(AlwaysNamed))
        {
            if (!IsDnsName(host) && !IPAddress.TryParse(host, out _))
            {
                error.WriteLine(ServerMessages.CertHostInvalid.Filled(host));
                return Usage;
            }

            if (!names.Contains(host, StringComparer.OrdinalIgnoreCase))
            {
                names.Add(host);
            }
        }

        string directory = Path.GetFullPath(outDirectory);
        Dictionary<string, string> files = FileNames.ToDictionary(n => n, n => Path.Combine(directory, n), StringComparer.Ordinal);
        List<string> targets = [.. files.Values];
        if (caKeyFile is not null)
        {
            targets.Add(Path.GetFullPath(caKeyFile));
        }

        foreach (string target in targets)
        {
            if (File.Exists(target) || Directory.Exists(target))
            {
                error.WriteLine(ServerMessages.PepperFileExists.Filled(target));
                return Usage;
            }
        }

        DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        DateTimeOffset serverNotAfter = notBefore.AddDays(days);
        DateTimeOffset authorityNotAfter = notBefore.AddDays(Math.Max(MinimumAuthorityDays, days + 30));

        using ECDsa authorityKey = NewKey();
        using ECDsa serverKey = NewKey();
        using ECDsa clientKey = NewKey();
        string authorityName = "KeysGateway evaluation CA " + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)); // fixed text: the name of a certificate
        using X509Certificate2 authority = CreateAuthority(authorityKey, authorityName, notBefore, authorityNotAfter);
        using X509Certificate2 server = CreateLeaf(authority, serverKey, names[0], names, forClient: false, notBefore, serverNotAfter);
        using X509Certificate2 client = CreateLeaf(authority, clientKey, clientName, [], forClient: true, notBefore, serverNotAfter);

        List<string> written = [];
        try
        {
            Write(written, files["ca.pem"], authority.ExportCertificatePem());
            Write(written, files["server.pem"], server.ExportCertificatePem());
            Write(written, files["server.key"], serverKey.ExportPkcs8PrivateKeyPem());
            Write(written, files["client.pem"], client.ExportCertificatePem());
            Write(written, files["client.key"], clientKey.ExportPkcs8PrivateKeyPem());
            if (caKeyFile is not null)
            {
                Write(written, Path.GetFullPath(caKeyFile), authorityKey.ExportPkcs8PrivateKeyPem());
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or SecretFileExistsException)
        {
            // Nothing is left half written.
            foreach (string file in written)
            {
                File.Delete(file);
            }

            error.WriteLine(ServerMessages.CertNotWritten.Filled(directory, ex.GetType().Name));
            return Usage;
        }

        output.WriteLine(ServerMessages.CertCreated.Filled(directory));
        output.WriteLine(ServerMessages.CertAuthorityLine.Filled(files["ca.pem"], authorityName, authority.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
        output.WriteLine(caKeyFile is null
            ? ServerMessages.CertAuthorityKeyDiscarded.CurrentValue
            : ServerMessages.CertAuthorityKeyKept.Filled(Path.GetFullPath(caKeyFile)));
        output.WriteLine(ServerMessages.CertServerLine.Filled(files["server.pem"], files["server.key"], string.Join(", ", names), server.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
        output.WriteLine(ServerMessages.CertClientLine.Filled(files["client.pem"], files["client.key"], clientName, client.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant()));
        output.WriteLine(ServerMessages.CertTrialNote.CurrentValue);
        return Ok;
    }

    private static void Write(List<string> written, string path, string pem)
    {
        SecretFiles.WriteNew(path, pem);
        written.Add(path);
    }

    private static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static X509Certificate2 CreateAuthority(ECDsa key, string name, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        CertificateRequest request = new("CN=" + name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        return request.CreateSelfSigned(notBefore, notAfter);
    }

    // A server certificate (names, serverAuth) or a client certificate (clientAuth), signed by the authority.
    private static X509Certificate2 CreateLeaf(X509Certificate2 authority, ECDsa key, string commonName, List<string> names, bool forClient, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        CertificateRequest request = new("CN=" + commonName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(forClient ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1")], critical: false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        if (names.Count > 0)
        {
            SubjectAlternativeNameBuilder alternativeNames = new();
            foreach (string name in names)
            {
                if (IPAddress.TryParse(name, out IPAddress? address))
                {
                    alternativeNames.AddIpAddress(address);
                }
                else
                {
                    alternativeNames.AddDnsName(name);
                }
            }

            request.CertificateExtensions.Add(alternativeNames.Build());
        }

        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // positive
        serial[0] |= 0x01; // never zero
        using X509Certificate2 signed = request.Create(authority, notBefore, notAfter, serial);
        return X509CertificateLoader.LoadCertificate(signed.RawData);
    }

    private static bool IsDnsName(string value) => DnsNamePattern().IsMatch(value) && value.Length <= 253 && !IPAddress.TryParse(value, out _);

    // Characters that are safe in a subject and in a file of the installers' own: letters, digits, dot, dash, underscore, space.
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 200)]
    private static partial Regex ClientNamePattern();

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 200)]
    private static partial Regex DnsNamePattern();
}
