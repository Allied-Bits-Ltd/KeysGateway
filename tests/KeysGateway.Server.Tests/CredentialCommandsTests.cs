using KeysGateway.Vault;

namespace KeysGateway.Server.Tests;

/// <summary>The pepper, token and KMIP credential commands check the pepper as the server does.</summary>
public sealed class CredentialCommandsTests
{
    private const string Variable = "KG_TEST_PEPPER";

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
