using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Tests;

/// <summary><c>cert create</c> makes an authority, a server certificate and a client certificate that work together.</summary>
public sealed class CertificateCommandsTests : IDisposable
{
    private readonly List<string> directories = [];

    public void Dispose()
    {
        foreach (string directory in directories)
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private string TempDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "kg-cert-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        directories.Add(directory);
        return directory;
    }

    [Fact]
    public void Create_writes_the_five_files_and_keeps_no_authority_key()
    {
        string dir = Path.Combine(TempDirectory(), "certs");

        (int? exit, string output, string error) = Run("cert", "create", "--out-dir", dir, "--host", "gateway.example.com", "--host", "10.1.2.3");

        Assert.Equal(CertificateCommands.Ok, exit);
        Assert.Empty(error);
        Assert.Equal(CertificateCommands.FileNames.Order(StringComparer.Ordinal), Directory.GetFiles(dir).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Contains("private key of the authority was not kept", output, StringComparison.Ordinal);
        foreach (string file in CertificateCommands.FileNames.Where(n => n.EndsWith(".key", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain(File.ReadAllText(Path.Combine(dir, file)).Split('\n')[1], output, StringComparison.Ordinal);
            Assert.StartsWith("-----BEGIN PRIVATE KEY-----", File.ReadAllText(Path.Combine(dir, file)), StringComparison.Ordinal);
        }

        if (!OperatingSystem.IsWindows())
        {
            foreach (string name in CertificateCommands.FileNames)
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, name)));
            }
        }
    }

    [Fact]
    public void The_server_certificate_has_the_names_and_the_server_and_client_certificates_chain_to_the_authority()
    {
        string dir = TempDirectory();
        Run("cert", "create", "--out-dir", dir, "--host", "gateway.example.com", "--host", "10.1.2.3", "--client", "app one");

        using X509Certificate2 authority = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "ca.pem")));
        using X509Certificate2 server = X509Certificate2.CreateFromPemFile(Path.Combine(dir, "server.pem"), Path.Combine(dir, "server.key"));
        using X509Certificate2 client = X509Certificate2.CreateFromPemFile(Path.Combine(dir, "client.pem"), Path.Combine(dir, "client.key"));
        Assert.True(server.HasPrivateKey);
        Assert.True(client.HasPrivateKey);

        Assert.True(authority.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal("CN=gateway.example.com", server.Subject);
        Assert.Equal("CN=app one", client.Subject);
        Assert.Equal(authority.Subject, server.Issuer);
        Assert.Equal(authority.Subject, client.Issuer);
        Assert.StartsWith("CN=KeysGateway evaluation CA ", authority.Subject, StringComparison.Ordinal);
        Assert.False(server.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);

        string names = server.Extensions["2.5.29.17"]!.Format(multiLine: true);
        foreach (string expected in new[] { "gateway.example.com", "10.1.2.3", "localhost", "127.0.0.1" })
        {
            Assert.Contains(expected, names, StringComparison.Ordinal);
        }

        Assert.Contains(server.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(), o => o.Value == "1.3.6.1.5.5.7.3.1");
        Assert.Contains(client.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(), o => o.Value == "1.3.6.1.5.5.7.3.2");
        Assert.True(server.NotBefore <= DateTime.Now && server.NotAfter > DateTime.Now.AddDays(360));
        Assert.True(authority.NotAfter > server.NotAfter);

        foreach (X509Certificate2 leaf in new[] { server, client })
        {
            using X509Chain chain = new();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(authority);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            Assert.True(chain.Build(leaf), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
        }
    }

    [Fact]
    public void The_client_line_prints_the_thumbprint_of_the_client_certificate()
    {
        string dir = TempDirectory();

        (_, string output, _) = Run("cert", "create", "--out-dir", dir);

        using X509Certificate2 client = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "client.pem")));
        Assert.Contains(client.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), output, StringComparison.Ordinal);
        Assert.Contains("CN " + CertificateCommands.DefaultClientName, output, StringComparison.Ordinal);
    }

    [Fact]
    public void Ca_key_keeps_the_authority_key_in_the_named_file()
    {
        string dir = TempDirectory();
        string keyFile = Path.Combine(TempDirectory(), "ca.key");

        (int? exit, string output, _) = Run("cert", "create", "--out-dir", dir, "--ca-key", keyFile);

        Assert.Equal(CertificateCommands.Ok, exit);
        Assert.Contains(keyFile, output, StringComparison.Ordinal);
        using X509Certificate2 authority = X509Certificate2.CreateFromPemFile(Path.Combine(dir, "ca.pem"), keyFile);
        Assert.True(authority.HasPrivateKey);
        Assert.DoesNotContain(File.ReadAllText(keyFile).Split('\n')[1], output, StringComparison.Ordinal);
    }

    [Fact]
    public void A_name_is_listed_once_whatever_its_case_and_the_first_name_is_the_subject()
    {
        string dir = TempDirectory();

        Run("cert", "create", "--out-dir", dir, "--host", "Gateway.Example.com", "--host", "gateway.example.com", "--host", "localhost");

        using X509Certificate2 server = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "server.pem")));
        Assert.Equal("CN=Gateway.Example.com", server.Subject);
        string names = server.Extensions["2.5.29.17"]!.Format(multiLine: true);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(names, @"gateway\.example\.com", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void An_existing_file_is_never_overwritten_and_nothing_else_is_written()
    {
        string dir = TempDirectory();
        File.WriteAllText(Path.Combine(dir, "server.key"), "keep me");

        (int? exit, string output, string error) = Run("cert", "create", "--out-dir", dir);

        Assert.Equal(CertificateCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains(Path.Combine(dir, "server.key"), error, StringComparison.Ordinal);
        Assert.Equal("keep me", File.ReadAllText(Path.Combine(dir, "server.key")));
        Assert.Single(Directory.GetFiles(dir));
    }

    [Theory]
    [InlineData("--host", "bad host name", "neither a host name nor an IP address")]
    [InlineData("--host", "-leading-dash.example", "neither a host name nor an IP address")]
    [InlineData("--days", "0", "number of days")]
    [InlineData("--days", "3651", "number of days")]
    [InlineData("--days", "many", "number of days")]
    [InlineData("--client", "bad;name", "cannot be a client name")]
    [InlineData("--client", "", "cannot be a client name")]
    [InlineData("--bogus", "x", "Unknown option --bogus")]
    public void Invalid_options_are_usage_errors_that_write_nothing(string option, string value, string expected)
    {
        string dir = Path.Combine(TempDirectory(), "certs");

        (int? exit, string output, string error) = Run("cert", "create", "--out-dir", dir, option, value);

        Assert.Equal(CertificateCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains(expected, error, StringComparison.Ordinal);
        Assert.False(Directory.Exists(dir));
    }

    [Fact]
    public void Missing_values_and_a_missing_out_dir_print_the_usage()
    {
        (int? exit, _, string error) = Run("cert", "create");
        Assert.Equal(CertificateCommands.Usage, exit);
        Assert.Contains("cert create --out-dir", error, StringComparison.Ordinal);

        (exit, _, error) = Run("cert", "create", "--out-dir");
        Assert.Equal(CertificateCommands.Usage, exit);
        Assert.Contains("--out-dir", error, StringComparison.Ordinal);

        (exit, _, error) = Run("cert");
        Assert.Equal(CertificateCommands.Usage, exit);
        Assert.Contains("cert create --out-dir", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Other_commands_are_not_certificate_commands()
    {
        Assert.Null(Run().Exit);
        Assert.Null(Run("pepper", "create").Exit);
    }

    private static (int? Exit, string Output, string Error) Run(params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int? exit = CertificateCommands.TryRun(args, output, error);
        return (exit, output.ToString(), error.ToString());
    }
}
