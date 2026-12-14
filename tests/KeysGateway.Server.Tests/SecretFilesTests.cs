using System.Text;

namespace KeysGateway.Server.Tests;

/// <summary>Secrets kept in files are read tolerantly and written only to new, owner-only files.</summary>
public sealed class SecretFilesTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-secret-" + Guid.NewGuid().ToString("N"));

    public SecretFilesTests()
    {
        Directory.CreateDirectory(dir);
    }

    [Fact]
    public void Pepper_file_with_bom_and_crlf_is_accepted()
    {
        string path = Path.Combine(dir, "pepper");
        byte[] text = [.. Encoding.UTF8.GetPreamble(), .. "c2VjcmV0\r\n"u8.ToArray()];
        File.WriteAllBytes(path, text);

        Assert.Equal("c2VjcmV0", SecretFiles.ReadSecret(path, out string? error));
        Assert.Null(error);
    }

    [Fact]
    public void A_file_larger_than_a_secret_is_an_error_without_its_content()
    {
        // A mistyped path to a large file (or a device) was read whole.
        string path = Path.Combine(dir, "big");
        File.WriteAllText(path, new string('Q', SecretFiles.MaxSecretFileBytes + 1));
        Assert.Null(SecretFiles.ReadSecret(path, out string? error));
        Assert.Contains("larger than", error, StringComparison.Ordinal);
        Assert.DoesNotContain("QQQQ", error, StringComparison.Ordinal);
    }

    [Fact]
    public void A_secret_file_readable_by_others_gives_a_warning()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Not executed: Unix file modes do not apply on Windows.");
            return;
        }

        string path = Path.Combine(dir, "open");
        File.WriteAllText(path, "c2VjcmV0");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Equal("c2VjcmV0", SecretFiles.ReadSecret(path, out string? error, out string? warning));
        Assert.Null(error);
        Assert.Contains("chmod 600", warning, StringComparison.Ordinal);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        SecretFiles.ReadSecret(path, out _, out string? none);
        Assert.Null(none);
    }

    [Fact]
    public void An_empty_or_missing_file_is_an_error_naming_the_file()
    {
        string empty = Path.Combine(dir, "empty");
        File.WriteAllText(empty, " \r\n");
        Assert.Null(SecretFiles.ReadSecret(empty, out string? emptyError));
        Assert.Contains(empty, emptyError, StringComparison.Ordinal);

        string missing = Path.Combine(dir, "missing");
        Assert.Null(SecretFiles.ReadSecret(missing, out string? missingError));
        Assert.Contains(missing, missingError, StringComparison.Ordinal);
    }

    [Fact]
    public void A_private_key_file_is_checked_like_a_pepper_file_without_its_content()
    {
        // The private-key file of the Azure ClientCertificate credential was not checked.
        string good = Path.Combine(dir, "azure.pem");
        File.WriteAllText(good, "-----BEGIN PRIVATE KEY----- QUJD");
        string big = Path.Combine(dir, "big.pfx");
        File.WriteAllText(big, new string('Q', SecretFiles.MaxCertificateFileBytes + 1));
        string empty = Path.Combine(dir, "empty.pem");
        File.WriteAllText(empty, string.Empty);

        Assert.True(SecretFiles.CheckPrivateFile(good, out string? goodError, out _));
        Assert.Null(goodError);
        Assert.False(SecretFiles.CheckPrivateFile(big, out string? bigError, out _));
        Assert.Contains("larger than", bigError, StringComparison.Ordinal);
        Assert.DoesNotContain("QQQQ", bigError, StringComparison.Ordinal);
        Assert.False(SecretFiles.CheckPrivateFile(empty, out string? emptyError, out _));
        Assert.Contains(empty, emptyError, StringComparison.Ordinal);
        Assert.False(SecretFiles.CheckPrivateFile(dir, out string? dirError, out _));
        Assert.Contains(dir, dirError, StringComparison.Ordinal);
        Assert.False(SecretFiles.CheckPrivateFile(Path.Combine(dir, "missing.pem"), out string? missingError, out _));
        Assert.Contains("missing.pem", missingError, StringComparison.Ordinal);
    }

    [Fact]
    public void A_private_key_file_open_to_others_is_reported_as_exposed()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Not executed: Unix file modes do not apply on Windows.");
            return;
        }

        string path = Path.Combine(dir, "azure.pem");
        File.WriteAllText(path, "key");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        Assert.True(SecretFiles.CheckPrivateFile(path, out _, out bool exposed));
        Assert.True(exposed);

        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.True(SecretFiles.CheckPrivateFile(path, out _, out exposed));
        Assert.False(exposed);
    }

    [Fact]
    public void Tls_certificate_and_key_files_are_read_bounded_and_only_as_regular_files()
    {
        // TLS key files were read without a size limit or a file type check.
        using KeysGateway.TestUtilities.TestPki pki = KeysGateway.TestUtilities.TestPki.Create();
        using (System.Security.Cryptography.X509Certificates.X509Certificate2 server = pki.IssueServer(["localhost"]))
        {
            pki.ExportPem(dir, new Dictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2> { ["server"] = server });
        }

        string cert = Path.Combine(dir, "server.pem");
        string key = Path.Combine(dir, "server.key");
        string keyText = File.ReadAllText(key);
        using (System.Security.Cryptography.X509Certificates.X509Certificate2? loaded = SecretFiles.LoadCertificateWithKey(cert, key, out string? error, out _))
        {
            Assert.Null(error);
            Assert.True(loaded?.HasPrivateKey);
        }

        // A directory, an empty file and an oversized file are refused, naming the file and never quoting its content.
        string empty = Path.Combine(dir, "empty.key");
        File.WriteAllText(empty, string.Empty);
        string big = Path.Combine(dir, "big.key");
        File.WriteAllText(big, keyText + new string('Q', SecretFiles.MaxSecretFileBytes));
        foreach (string bad in (string[])[dir, empty, big])
        {
            Assert.Null(SecretFiles.LoadCertificateWithKey(cert, bad, out string? error, out _));
            Assert.Contains(bad, error, StringComparison.Ordinal);
            Assert.DoesNotContain("QQQQ", error, StringComparison.Ordinal);
            Assert.DoesNotContain(keyText[40..80], error, StringComparison.Ordinal);
        }

        Assert.Null(SecretFiles.LoadCertificateWithKey(cert, big, out string? bigError, out _));
        Assert.Contains("larger than", bigError, StringComparison.Ordinal);
        string bigCa = Path.Combine(dir, "big.pem");
        File.WriteAllText(bigCa, new string('Q', SecretFiles.MaxCertificateFileBytes + 1));
        System.Security.Cryptography.X509Certificates.X509Certificate2Collection cas = [];
        Assert.False(SecretFiles.TryImportCertificates(bigCa, cas, out string? caError));
        Assert.Contains("larger than", caError, StringComparison.Ordinal);
        Assert.False(SecretFiles.TryImportCertificates(dir, cas, out string? dirError));
        Assert.Contains("not a regular file", dirError, StringComparison.Ordinal);
        Assert.True(SecretFiles.TryImportCertificates(Path.Combine(dir, "ca.pem"), cas, out _));
        Assert.Single(cas);
    }

    [Fact]
    public void A_tls_key_file_open_to_others_gives_a_warning_and_a_device_is_refused()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Not executed: Unix file modes and devices do not apply on Windows.");
            return;
        }

        using KeysGateway.TestUtilities.TestPki pki = KeysGateway.TestUtilities.TestPki.Create();
        using (System.Security.Cryptography.X509Certificates.X509Certificate2 server = pki.IssueServer(["localhost"]))
        {
            pki.ExportPem(dir, new Dictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2> { ["server"] = server });
        }

        string cert = Path.Combine(dir, "server.pem");
        string key = Path.Combine(dir, "server.key");
        File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        using (System.Security.Cryptography.X509Certificates.X509Certificate2? open = SecretFiles.LoadCertificateWithKey(cert, key, out string? error, out string? warning))
        {
            Assert.NotNull(open);
            Assert.Null(error);
            Assert.Contains("chmod 600", warning, StringComparison.Ordinal);
        }

        File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        using (System.Security.Cryptography.X509Certificates.X509Certificate2? closed = SecretFiles.LoadCertificateWithKey(cert, key, out _, out string? none))
        {
            Assert.NotNull(closed);
            Assert.Null(none);
        }

        // A device would be read without end (or a pipe would block); it is refused before reading.
        Assert.Null(SecretFiles.LoadCertificateWithKey(cert, "/dev/zero", out string? deviceError, out _));
        Assert.Contains("not a regular file", deviceError, StringComparison.Ordinal);
    }

    [Fact]
    public void WriteNew_creates_parent_directories_owner_only_and_never_overwrites()
    {
        string path = Path.Combine(dir, "a", "b", "pepper");

        SecretFiles.WriteNew(path, "value");

        Assert.Equal("value", File.ReadAllText(path));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.Combine(dir, "a")));
        }

        Assert.Throws<SecretFileExistsException>(() => SecretFiles.WriteNew(path, "other"));
        Assert.Equal("value", File.ReadAllText(path));
    }

    public void Dispose()
    {
        Directory.Delete(dir, recursive: true);
    }
}
