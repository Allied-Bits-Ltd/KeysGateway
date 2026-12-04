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
