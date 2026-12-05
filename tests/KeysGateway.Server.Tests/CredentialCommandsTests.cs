using KeysGateway.Vault;

namespace KeysGateway.Server.Tests;

/// <summary>The pepper, token and KMIP credential commands check the pepper as the server does.</summary>
public sealed class CredentialCommandsTests : IDisposable
{
    private const string Variable = "KG_TEST_PEPPER";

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
        string directory = Path.Combine(Path.GetTempPath(), "kg-cred-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        directories.Add(directory);
        return directory;
    }

    [Fact]
    public void Pepper_create_prints_32_random_bytes()
    {
        (int? exit, string output, _) = Run([], "pepper", "create");
        Assert.Equal(CredentialCommands.Ok, exit);
        Assert.Equal(32, Convert.FromBase64String(output.Trim()).Length);
    }

    [Fact]
    public void Token_create_prints_a_token_and_the_hash_the_server_accepts()
    {
        byte[] pepper = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        (int? exit, string output, _) = Run(new() { [Variable] = Convert.ToBase64String(pepper) }, "token", "create", Variable);
        Assert.Equal(CredentialCommands.Ok, exit);
        string[] lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string token = lines[0][(lines[0].LastIndexOf(' ') + 1)..];
        string hash = lines[1][(lines[1].LastIndexOf(' ') + 1)..];
        Assert.Equal(lines[0].LastIndexOf(' '), lines[1].LastIndexOf(' ')); // the values are aligned
        Assert.StartsWith("TokenHash (put this in the configuration):", lines[1], StringComparison.Ordinal);
        Assert.Equal(VaultTokens.Hash(pepper, token), hash);
    }

    [Theory]
    [InlineData(null, "Set KG_TEST_PEPPER")]
    [InlineData("not base64!", "is not valid base64")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA==", "at least 32 bytes")] // 16 bytes
    public void A_missing_malformed_or_short_pepper_is_a_usage_error_not_a_crash(string? value, string expected)
    {
        Dictionary<string, string> environment = value is null ? [] : new() { [Variable] = value };
        foreach (string[] args in new[] { new[] { "token", "create", Variable }, new[] { "kmip-credential", "create", "user1", Variable } })
        {
            (int? exit, string output, string error) = Run(environment, args);
            Assert.Equal(CredentialCommands.Usage, exit);
            Assert.Empty(output);
            Assert.Contains(expected, error, StringComparison.Ordinal);
            if (value is not null)
            {
                Assert.DoesNotContain(value, error, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void Pepper_create_out_writes_owner_only_and_prints_no_secret()
    {
        string path = Path.Combine(TempDirectory(), "secrets", "token-pepper");

        (int? exit, string output, string error) = Run([], "pepper", "create", "--out", path);

        Assert.Equal(CredentialCommands.Ok, exit);
        Assert.Empty(error);
        string pepper = File.ReadAllText(path);
        Assert.Equal(32, Convert.FromBase64String(pepper).Length);
        Assert.Contains(path, output, StringComparison.Ordinal);
        Assert.DoesNotContain(pepper, output, StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public void Pepper_create_out_refuses_an_existing_file()
    {
        string path = Path.Combine(TempDirectory(), "token-pepper");
        File.WriteAllText(path, "keep me");

        (int? exit, string output, string error) = Run([], "pepper", "create", "--out", path);

        Assert.Equal(CredentialCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains(path, error, StringComparison.Ordinal);
        Assert.Equal("keep me", File.ReadAllText(path));
    }

    [Fact]
    public void Pepper_create_out_without_a_file_is_a_usage_error()
    {
        (int? exit, _, string error) = Run([], "pepper", "create", "--out");

        Assert.Equal(CredentialCommands.Usage, exit);
        Assert.Contains("--out", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Token_create_with_pepper_file_matches_the_server_hash()
    {
        byte[] pepper = Enumerable.Range(10, 32).Select(i => (byte)i).ToArray();
        string path = Path.Combine(TempDirectory(), "pepper");
        File.WriteAllText(path, Convert.ToBase64String(pepper) + "\r\n");
        Dictionary<string, string> environment = new() { [Variable] = "ignored, not even base64" };

        (int? exit, string output, _) = Run(environment, "token", "create", "--pepper-file", path);
        Assert.Equal(CredentialCommands.Ok, exit);
        string[] lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string token = lines[0][(lines[0].LastIndexOf(' ') + 1)..];
        Assert.Equal(VaultTokens.Hash(pepper, token), lines[1][(lines[1].LastIndexOf(' ') + 1)..]);

        (int? kmipExit, string kmipOutput, _) = Run(environment, "kmip-credential", "create", "--pepper-file", path, "user1");
        Assert.Equal(CredentialCommands.Ok, kmipExit);
        Assert.Contains("CredentialUsername:     user1", kmipOutput, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", "is empty")]
    [InlineData("not base64!", "is not valid base64")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA==", "at least 32 bytes")] // 16 bytes
    public void Empty_or_short_pepper_file_fails_like_the_variable(string content, string expected)
    {
        string path = Path.Combine(TempDirectory(), "pepper");
        File.WriteAllText(path, content);

        foreach (string[] args in new[] { new[] { "token", "create", "--pepper-file", path }, new[] { "kmip-credential", "create", "user1", "--pepper-file", path } })
        {
            (int? exit, string output, string error) = Run([], args);
            Assert.Equal(CredentialCommands.Usage, exit);
            Assert.Empty(output);
            Assert.Contains(expected, error, StringComparison.Ordinal);
            Assert.Contains(path, error, StringComparison.Ordinal);
            if (content.Length > 0)
            {
                Assert.DoesNotContain(content, error, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void Kmip_credential_without_a_username_prints_the_usage()
    {
        (int? exit, string output, string error) = Run([], "kmip-credential", "create", "--pepper-file", "x");

        Assert.Equal(CredentialCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains("kmip-credential create <username>", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("kmip-credential create <username>", "kmip-credential", "create")]
    [InlineData("kmip-credential create <username>", "kmip-credential")]
    [InlineData("kmip-credential create <username>", "kmip-credential", "delete", "user1")]
    [InlineData("token create [<pepper-variable>]", "token")]
    [InlineData("token create [<pepper-variable>]", "token", "list")]
    [InlineData("pepper create [--out <file>]", "pepper")]
    [InlineData("pepper create [--out <file>]", "pepper", "--out", "x")]
    public void A_credential_command_with_missing_arguments_prints_the_usage_and_does_not_start_the_gateway(string usage, params string[] args)
    {
        (int? exit, string output, string error) = Run([], args);

        Assert.Equal(CredentialCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains(usage, error, StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_pepper_file_is_a_usage_error_naming_the_file()
    {
        string path = Path.Combine(TempDirectory(), "absent");

        (int? exit, string output, string error) = Run([], "token", "create", "--pepper-file", path);

        Assert.Equal(CredentialCommands.Usage, exit);
        Assert.Empty(output);
        Assert.Contains(path, error, StringComparison.Ordinal);
    }

    [Fact]
    public void Other_commands_are_not_handled()
    {
        Assert.Null(Run([], "admin", "check").Exit);
        Assert.Null(Run([]).Exit);
    }

    private static (int? Exit, string Output, string Error) Run(Dictionary<string, string> environment, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int? exit = CredentialCommands.TryRun(args, environment.GetValueOrDefault, output, error);
        return (exit, output.ToString(), error.ToString());
    }
}
