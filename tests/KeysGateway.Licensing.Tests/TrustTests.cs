using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Licensing.Tests;

public sealed class TrustTests
{
    [Fact]
    public void Policy_pins_only_the_production_root()
    {
        using var cert = X509Certificate2.CreateFromPem(LicensingTrust.RootPem);

        Assert.Equal(
            "274C73D5020563F52DA5819546F357E1C0CA0CD72BCB2CE1CDCD09DF0E311287",
            Convert.ToHexString(SHA256.HashData(cert.RawData)));
        Assert.Equal(1, System.Text.RegularExpressions.Regex.Count(LicensingTrust.RootPem, "-----BEGIN CERTIFICATE-----"));
        Assert.NotNull(LicensingTrust.Policy);
    }

    [Fact]
    public void Signer_eku_is_the_allied_bits_eku()
    {
        Assert.Equal("2.25.188026023633945711327794298033842712523", LicensingTrust.SignerEku);
    }

    [Fact]
    public void Build_constants_are_set()
    {
        Assert.Equal(1, BuildInfo.ProductId);
        Assert.Equal(1, BuildInfo.MajorVersion);

        string? explicitDate = typeof(TrustTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "KeysGatewayReleaseDate")?.Value;
        if (!string.IsNullOrEmpty(explicitDate))
        {
            Assert.Skip("The build was given KeysGatewayReleaseDate explicitly; the date is not the HEAD commit date.");
        }

        string? output = RunGit();
        if (output is null)
        {
            Assert.Skip("git is absent: the release date cannot be compared with the HEAD commit date.");
        }

        long seconds = long.Parse(output.Trim(), CultureInfo.InvariantCulture);
        var expected = DateOnly.FromDateTime(DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime);
        Assert.Equal(expected, BuildInfo.ReleaseDate);
    }

    private static string? RunGit()
    {
        try
        {
            var info = new ProcessStartInfo("git", "log -1 --format=%ct")
            {
                WorkingDirectory = AppContext.BaseDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var process = Process.Start(info);
            if (process is null)
            {
                return null;
            }

            string text = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 ? text : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}
