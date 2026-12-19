using KeysGateway.Licensing;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Configuration;

namespace KeysGateway.Server.Tests;

/// <summary><c>license check</c>: exit codes, what goes to which stream, and that the key text never does.</summary>
public sealed class LicenseCommandsTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-licensecmd-" + Guid.NewGuid().ToString("N"));
    private readonly TestLicensing licensing = new();
    private readonly LicenseChecker checker;
    private readonly ManualTimeProvider clock = new(new DateTimeOffset(2027, 2, 1, 0, 0, 0, TimeSpan.Zero));
    private readonly StringWriter output = new();
    private readonly StringWriter error = new();

    public LicenseCommandsTests()
    {
        Directory.CreateDirectory(dir);
        checker = LicenseMonitorTests.TestChecker(licensing);
    }

    private string KeyPath => Path.Combine(dir, LicenseKeyFile.DefaultFileName);

    public void Dispose()
    {
        licensing.Dispose();
        output.Dispose();
        error.Dispose();
        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public void A_valid_key_exits_0_and_is_described_on_output()
    {
        string key = licensing.Mint(LicenseMonitorTests.Data("Command Licensee Ltd."));
        File.WriteAllText(KeyPath, key);

        int exit = Run(LicenseMonitorTests.Configuration());

        Assert.Equal(LicenseCommands.Valid, exit);
        Assert.Contains("Command Licensee Ltd.", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(KeyPath, output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());
        AssertNoKeyText(key);
    }

    [Fact]
    public void A_key_file_named_in_the_configuration_is_used()
    {
        string key = licensing.Mint(LicenseMonitorTests.Data("Elsewhere Ltd."));
        string other = Path.Combine(dir, "other.key");
        File.WriteAllText(other, key);

        int exit = Run(LicenseMonitorTests.Configuration("other.key"));

        Assert.Equal(LicenseCommands.Valid, exit);
        Assert.Contains("Elsewhere Ltd.", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void No_key_exits_1_and_says_so_on_output()
    {
        int exit = Run(LicenseMonitorTests.Configuration());

        Assert.Equal(LicenseCommands.NoKey, exit);
        Assert.Equal(LicenseText.Describe(checker.Check(LicenseKeyFile.ReadConfigured(dir, null), null, clock)) + Environment.NewLine, output.ToString());
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public void A_refused_key_exits_3_with_the_reason_on_error()
    {
        string key = licensing.Mint(LicenseMonitorTests.Data("Refused Ltd."));
        File.WriteAllText(KeyPath, key[..^6] + "AAAAAA");

        int exit = Run(LicenseMonitorTests.Configuration());

        Assert.Equal(LicenseCommands.Refused, exit);
        Assert.Equal(string.Empty, output.ToString());
        Assert.Contains(KeyPath, error.ToString(), StringComparison.Ordinal);
        Assert.NotEqual(string.Empty, error.ToString());
        AssertNoKeyText(key);
    }

    [Fact]
    public void An_unreadable_key_file_exits_3()
    {
        Directory.CreateDirectory(KeyPath); // a directory instead of a file

        int exit = Run(LicenseMonitorTests.Configuration());

        Assert.Equal(LicenseCommands.Refused, exit);
        Assert.Equal(string.Empty, output.ToString());
        Assert.NotEqual(string.Empty, error.ToString());
    }

    [Fact]
    public void An_empty_or_oversized_key_file_exits_3()
    {
        File.WriteAllText(KeyPath, "  \r\n");
        Assert.Equal(LicenseCommands.Refused, Run(LicenseMonitorTests.Configuration()));

        File.WriteAllText(KeyPath, new string('A', 200_000));
        Assert.Equal(LicenseCommands.Refused, Run(LicenseMonitorTests.Configuration()));
    }

    [Fact]
    public void An_invalid_configured_path_exits_3_without_the_setting_value_leaking_control_characters()
    {
        int exit = Run(LicenseMonitorTests.Configuration("bad\0path"));

        Assert.Equal(LicenseCommands.Refused, exit);
        Assert.DoesNotContain('\0', error.ToString());
    }

    [Fact]
    public void An_extra_argument_exits_2()
    {
        int exit = LicenseCommands.UnexpectedArgument("--verbose", error);

        Assert.Equal(LicenseCommands.Usage, exit);
        Assert.Contains("license check", error.ToString(), StringComparison.Ordinal);
        Assert.Contains("--verbose", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Another_command_exits_2_and_help_exits_0()
    {
        Assert.Equal(LicenseCommands.Usage, LicenseCommands.Other(["frobnicate"], output, error));
        Assert.Contains("frobnicate", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(LicenseCommands.Usage, LicenseCommands.Other([], output, error));

        Assert.Equal(LicenseCommands.Valid, LicenseCommands.Other(["help"], output, error));
        Assert.Contains("license check", output.ToString(), StringComparison.Ordinal);
    }

    private int Run(IConfiguration configuration) => LicenseCommands.Check(configuration, dir, checker, output, error, clock);

    private void AssertNoKeyText(string key)
    {
        string all = output + error.ToString();
        Assert.DoesNotContain(key, all, StringComparison.Ordinal);
        Assert.DoesNotContain(key[..40], all, StringComparison.Ordinal);
    }
}
