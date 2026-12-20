using KeysGateway.Licensing;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The relative <c>License:KeyFile</c> setting, with the current directory changed.</summary>
[Collection(CurrentDirectory.Collection)]
public sealed class LicenseKeyFileCurrentDirectoryTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-license-cwd-" + Guid.NewGuid().ToString("N"));
    private readonly TestLicensing licensing = new();

    public LicenseKeyFileCurrentDirectoryTests() => Directory.CreateDirectory(Path.Combine(dir, "root", "keys"));

    public void Dispose()
    {
        licensing.Dispose();
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort clean-up of the temporary folder
        }
    }

    [Fact]
    public void Relative_KeyFile_resolves_against_content_root()
    {
        string root = Path.Combine(dir, "root");
        string current = Path.Combine(dir, "current");
        Directory.CreateDirectory(Path.Combine(current, "keys"));
        File.WriteAllText(Path.Combine(root, "keys", "my.key"), licensing.Mint(LicenseMonitorTests.Data("Content Root Ltd.")));
        File.WriteAllText(Path.Combine(current, "keys", "my.key"), licensing.Mint(LicenseMonitorTests.Data("Current Directory Ltd.")));
        using CollectingLoggerFactory logs = new();
        string original = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = current;
            LicenseCheckResult result = LicenseMonitor.CheckOnce(
                LicenseMonitorTests.Configuration(Path.Combine("keys", "my.key")), root, LicenseMonitorTests.TestChecker(licensing), logs.CreateLogger<LicenseMonitor>(), LicenseLog.StartupTrigger);

            Assert.Equal(Path.Combine(root, "keys", "my.key"), result.Source);
            Assert.Contains("Content Root Ltd.", Assert.Single(logs.Entries, e => e.EventId == 7300).Message, StringComparison.Ordinal);
        }
        finally
        {
            Environment.CurrentDirectory = original;
        }
    }
}
