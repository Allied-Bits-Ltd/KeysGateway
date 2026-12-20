using System.Globalization;
using System.Text;
using AlliedBits.LicenseKeyLib;
using KeysGateway.TestUtilities;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Licensing.Tests;

// Keys are bearer credentials: assertion messages never carry a key string, only scenario names.
[Collection(LicensingLanguage.Collection)]
public sealed class LicenseLogTests : IDisposable
{
    private const string MissingText = "No license key found. The product may be used only for evaluation or under a non-commercial license";

    private static readonly DateOnly ReleaseDate = new(2027, 3, 1);

    private readonly TestLicensing licensing = new();
    private readonly List<string> tempFiles = [];

    public static TheoryData<string> Refusals { get; } = new()
    {
        "corrupted", "not-genuine", "not-genuine-without-eku", "withdrawn", "other-product", "unknown-type", "type-mismatch",
        "expired", "version-below-minimum", "version-limit-reached", "version-released-after-limit",
    };

    public static TheoryData<string> AllScenarios { get; } = new()
    {
        "valid", "valid-evaluation", "grace", "clock-behind", "missing", "unreadable", "empty", "too-large",
        "corrupted", "not-genuine", "not-genuine-without-eku", "withdrawn", "other-product", "unknown-type", "type-mismatch",
        "expired", "version-below-minimum", "version-limit-reached", "version-released-after-limit",
    };

    public void Dispose()
    {
        licensing.Dispose();
        foreach (string file in tempFiles)
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void A_valid_key_is_logged_with_its_report()
    {
        (_, LicenseCheckResult result) = Scenario("valid");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7300, entry.EventId);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains("Test Licensee Ltd.", entry.Message, StringComparison.Ordinal);
        Assert.Contains("Internal Server", entry.Message, StringComparison.Ordinal);
        Assert.Contains("seats: 5,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("latest major version: 2,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("updates until: 2027-12-31,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("term: expires on 2028-01-01", entry.Message, StringComparison.Ordinal);
        Assert.Contains("license.key", entry.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evaluation", entry.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_perpetual_key_without_limits_says_unlimited_and_any()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(seats: -1, type: 2)));
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7300, entry.EventId);
        Assert.Contains("Public Server", entry.Message, StringComparison.Ordinal);
        Assert.Contains("seats: unlimited,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("latest major version: any,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("updates until: unlimited,", entry.Message, StringComparison.Ordinal);
        Assert.Contains("term: perpetual", entry.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_evaluation_key_is_marked()
    {
        (_, LicenseCheckResult result) = Scenario("valid-evaluation");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7300, entry.EventId);
        Assert.Contains("Internal Server, evaluation license,", entry.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_file_is_logged_with_the_exact_text_and_no_path()
    {
        string path = Path.Combine(Path.GetTempPath(), "kg-license-" + Guid.NewGuid().ToString("N") + ".key");
        LicenseCheckResult result = Checker().Check(LicenseKeyFile.Read(path), null, Clock());
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7301, entry.EventId);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(MissingText, entry.Message);
    }

    [Theory]
    [MemberData(nameof(Refusals))]
    public void A_refused_key_is_logged_with_the_outcome_and_the_detail(string name)
    {
        (_, LicenseCheckResult result) = Scenario(name);
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7302, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(result.Outcome.ToCode(), entry.Message, StringComparison.Ordinal);
        Assert.Contains("license.key", entry.Message, StringComparison.Ordinal);
        if (result.Detail is { } detail)
        {
            Assert.Contains(detail, entry.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Refusal_reasons_name_the_values()
    {
        Assert.Contains("expired on 2027-04-01", Message("expired"), StringComparison.Ordinal);
        Assert.Contains("the Public Server license, but the Internal Server license is required", Message("type-mismatch"), StringComparison.Ordinal);
        Assert.Contains("major version 2 or later, this build is version 1", Message("version-below-minimum"), StringComparison.Ordinal);
        Assert.Contains("major versions up to 0, this build is version 1", Message("version-limit-reached"), StringComparison.Ordinal);
        Assert.Contains("released up to 2027-02-01, this build was released on 2027-03-01", Message("version-released-after-limit"), StringComparison.Ordinal);
        Assert.Contains("(type 9)", Message("unknown-type"), StringComparison.Ordinal);

        string Message(string name)
        {
            using CollectingLoggerFactory loggers = new();
            LicenseLog.Write(Logger(loggers, LogLevel.Information), Scenario(name).Result, "startup");
            return Assert.Single(loggers.Entries).Message;
        }
    }

    [Fact]
    public void An_unreadable_file_is_logged_with_the_exception_type()
    {
        (_, LicenseCheckResult result) = Scenario("unreadable");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7303, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("UnauthorizedAccessException", entry.Message, StringComparison.Ordinal);
        Assert.Contains("unreadable", entry.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("too-large")]
    public void An_empty_or_too_large_file_is_logged(string name)
    {
        (_, LicenseCheckResult result) = Scenario(name);
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        CollectingLoggerFactory.LogEntry entry = Assert.Single(loggers.Entries);
        Assert.Equal(7303, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(result.Outcome.ToCode(), entry.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_key_in_its_grace_period_logs_the_last_day()
    {
        (_, LicenseCheckResult result) = Scenario("grace");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        Assert.Equal([7300, 7304], loggers.Entries.Select(e => e.EventId));
        Assert.Contains("grace period until 2027-06-19", loggers.Entries[0].Message, StringComparison.Ordinal);
        Assert.Equal(LogLevel.Warning, loggers.Entries[1].Level);
        Assert.Contains("2027-06-19", loggers.Entries[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_clock_behind_the_license_logs_both_dates()
    {
        (_, LicenseCheckResult result) = Scenario("clock-behind");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Information), result, "startup");

        Assert.Equal([7300, 7305], loggers.Entries.Select(e => e.EventId));
        Assert.Equal(LogLevel.Warning, loggers.Entries[1].Level);
        Assert.Contains("2026-01-01", loggers.Entries[1].Message, StringComparison.Ordinal);
        Assert.Contains("2027-03-01", loggers.Entries[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Debug_shows_the_trigger_and_the_validation_and_Information_does_not()
    {
        (_, LicenseCheckResult result) = Scenario("not-genuine");
        using CollectingLoggerFactory debug = new();
        using CollectingLoggerFactory information = new();

        LicenseLog.Write(Logger(debug, LogLevel.Debug), result, "configuration-reload");
        LicenseLog.Write(Logger(information, LogLevel.Information), result, "configuration-reload");

        CollectingLoggerFactory.LogEntry started = Assert.Single(debug.Entries, e => e.EventId == 7310);
        Assert.Equal(LogLevel.Debug, started.Level);
        Assert.Contains("configuration-reload", started.Message, StringComparison.Ordinal);
        Assert.Contains("license.key", started.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry validated = Assert.Single(debug.Entries, e => e.EventId == 7312);
        Assert.Equal(LogLevel.Debug, validated.Level);
        Assert.Contains("not-genuine", validated.Message, StringComparison.Ordinal);
        Assert.Contains(result.Detail!, validated.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(debug.Entries, e => e.EventId is 7311);
        Assert.Equal([7302], information.Entries.Select(e => e.EventId));
    }

    [Fact]
    public void Debug_shows_the_trusted_license_id_and_the_thumbprints_of_a_valid_key()
    {
        (_, LicenseCheckResult result) = Scenario("valid");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Debug), result, "startup");

        CollectingLoggerFactory.LogEntry validated = Assert.Single(loggers.Entries, e => e.EventId == 7312);
        Assert.Contains("license ID 1001", validated.Message, StringComparison.Ordinal);
        Assert.Contains(result.SignerThumbprint!, validated.Message, StringComparison.Ordinal);
        Assert.Contains(result.RootThumbprint!, validated.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry evaluated = Assert.Single(loggers.Entries, e => e.EventId == 7313);
        Assert.Equal(LogLevel.Debug, evaluated.Level);
        Assert.Contains("term active", evaluated.Message, StringComparison.Ordinal);
        Assert.Contains("failures none", evaluated.Message, StringComparison.Ordinal);
        Assert.Contains("eligibility eligible", evaluated.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(loggers.Entries, e => e.EventId == 7311);
    }

    [Fact]
    public void An_untrusted_key_shows_no_license_id()
    {
        (_, LicenseCheckResult result) = Scenario("not-genuine");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Debug), result, "startup");

        Assert.Contains("license ID -", Assert.Single(loggers.Entries, e => e.EventId == 7312).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refusal_by_version_shows_the_failures_in_the_evaluation()
    {
        (_, LicenseCheckResult result) = Scenario("version-below-minimum");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Debug), result, "startup");

        Assert.Contains("below-minimum-major", Assert.Single(loggers.Entries, e => e.EventId == 7313).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Trace_shows_the_file_read()
    {
        (_, LicenseCheckResult result) = Scenario("valid");
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Trace), result, "startup");

        CollectingLoggerFactory.LogEntry read = Assert.Single(loggers.Entries, e => e.EventId == 7311);
        Assert.Equal(LogLevel.Trace, read.Level);
        Assert.Contains("read", read.Message, StringComparison.Ordinal);
        Assert.Contains(result.FileLength.ToString(CultureInfo.InvariantCulture) + " bytes", read.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Trace_shows_a_missing_file_and_no_validation()
    {
        string path = Path.Combine(Path.GetTempPath(), "kg-license-" + Guid.NewGuid().ToString("N") + ".key");
        LicenseCheckResult result = Checker().Check(LicenseKeyFile.Read(path), null, Clock());
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Trace), result, "key-file-changed");

        Assert.Equal([7310, 7311, 7301], loggers.Entries.Select(e => e.EventId));
        Assert.Contains("missing, 0 bytes", loggers.Entries[1].Message, StringComparison.Ordinal);
        Assert.Contains(path, loggers.Entries[0].Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(AllScenarios))]
    public void No_entry_contains_the_key(string name)
    {
        (string? key, LicenseCheckResult result) = Scenario(name);
        using CollectingLoggerFactory loggers = new();

        LicenseLog.Write(Logger(loggers, LogLevel.Trace), result, "startup");

        Assert.NotEmpty(loggers.Entries);
        if (key is null)
        {
            return;
        }

        List<string> secrets = SecretsOf(key);
        Assert.True(secrets.Count > 20, "The scenario has too few secrets to check.");
        string all = string.Join('\n', Enumerable.Concat(loggers.Entries.Select(e => e.Text), [LicenseText.Describe(result)]));
        Assert.DoesNotContain(secrets, secret => all.Contains(secret, StringComparison.Ordinal));
    }

    private static List<string> SecretsOf(string key)
    {
        string symbols = new([.. key.Where(char.IsLetterOrDigit)]);
        List<string> secrets = [key.Trim(), symbols, key.Trim()[..16]];
        for (int i = 0; i + 5 <= symbols.Length; i += 5)
        {
            // A group of only hex digits could occur by chance in a certificate thumbprint, logged at Trace.
            string group = symbols.Substring(i, 5);
            if (!group.All(char.IsAsciiHexDigitUpper))
            {
                secrets.Add(group);
            }
        }

        // A corrupted key cannot be decoded; its text is checked all the same.
        if (LicenseKeyText.TryDecode(key, out byte[]? binary, out _))
        {
            secrets.Add(Convert.ToBase64String(binary));
            secrets.Add(Convert.ToHexString(binary));
            secrets.Add(Convert.ToHexString(binary).ToLowerInvariant());
        }

        return secrets;
    }

    private static LevelFilter Logger(CollectingLoggerFactory factory, LogLevel minimum) => new LevelFilter(factory.CreateLogger("license"), minimum);

    private static ManualTimeProvider Clock(int year = 2027, int month = 6, int day = 1) => new(new DateTimeOffset(year, month, day, 12, 0, 0, TimeSpan.Zero));

    private LicenseChecker Checker(bool revoking = false) =>
        new(revoking ? licensing.PolicyRevoking(1001) : licensing.Policy, 1, ReleaseDate);

    private LicenseCheckResult Check(string key, LicenseKeyType? expectedType = null) =>
        Checker().Check(Content(key), expectedType, Clock());

    private static LicenseKeyFileContent Content(string key) => new(LicenseFileStatus.Read, "license.key", key, null, Encoding.UTF8.GetByteCount(key));

    private (string? Key, LicenseCheckResult Result) Scenario(string name)
    {
        string? key = null;
        LicenseCheckResult result;
        switch (name)
        {
            case "valid":
                key = licensing.Mint(TestLicensing.Data(majorLimit: 3, updateEnd: new DateOnly(2027, 12, 31), expiration: new DateOnly(2028, 1, 1)));
                result = Check(key);
                break;
            case "valid-evaluation":
                key = licensing.Mint(TestLicensing.Data(evaluation: true));
                result = Check(key);
                break;
            case "grace":
                key = licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 5, 20), cooldownDays: 30));
                result = Check(key);
                break;
            case "clock-behind":
                key = licensing.Mint(TestLicensing.Data());
                result = Checker().Check(Content(key), null, Clock(2026, 1, 1));
                break;
            case "missing":
                result = Checker().Check(LicenseKeyFile.Read(UniquePath()), null, Clock());
                break;
            case "unreadable":
                result = Checker().Check(new LicenseKeyFileContent(LicenseFileStatus.Unreadable, "license.key", null, nameof(UnauthorizedAccessException), 0), null, Clock());
                break;
            case "empty":
                result = Checker().Check(LicenseKeyFile.Read(WriteFile(" \r\n\t ")), null, Clock());
                break;
            case "too-large":
                result = Checker().Check(LicenseKeyFile.Read(WriteFile(new string('A', LicenseKeyText.MaxTextLength + 1))), null, Clock());
                break;
            case "corrupted":
                key = licensing.Mint(TestLicensing.Data());
                key = Corrupt(key);
                result = Check(key);
                break;
            case "not-genuine":
                key = licensing.Mint(TestLicensing.Data(), TestSigner.OtherRoot);
                result = Check(key);
                break;
            case "not-genuine-without-eku":
                key = licensing.Mint(TestLicensing.Data(), TestSigner.WithoutEku);
                result = Check(key);
                break;
            case "withdrawn":
                key = licensing.Mint(TestLicensing.Data());
                result = Checker(revoking: true).Check(Content(key), null, Clock());
                break;
            case "other-product":
                key = licensing.Mint(TestLicensing.Data(product: 2));
                result = Check(key);
                break;
            case "unknown-type":
                key = licensing.Mint(TestLicensing.Data(type: 9));
                result = Check(key);
                break;
            case "type-mismatch":
                key = licensing.Mint(TestLicensing.Data(type: 2));
                result = Check(key, LicenseKeyType.InternalServer);
                break;
            case "expired":
                key = licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 4, 1)));
                result = Check(key);
                break;
            case "version-below-minimum":
                key = licensing.Mint(TestLicensing.Data(minimumMajor: 2));
                result = Check(key);
                break;
            case "version-limit-reached":
                key = licensing.Mint(TestLicensing.Data(majorLimit: 1));
                result = Check(key);
                break;
            case "version-released-after-limit":
                key = licensing.Mint(TestLicensing.Data(releaseDateLimit: new DateOnly(2027, 2, 1)));
                result = Check(key);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(name));
        }

        return (key, result);
    }

    private static string Corrupt(string key)
    {
        char[] chars = key.ToCharArray();
        int index = chars.Length / 2;
        while (!char.IsLetterOrDigit(chars[index]))
        {
            index++;
        }

        chars[index] = chars[index] == 'A' ? 'B' : 'A';
        return new string(chars);
    }

    private static string UniquePath() => Path.Combine(Path.GetTempPath(), "kg-license-" + Guid.NewGuid().ToString("N") + ".key");

    private string WriteFile(string text)
    {
        string path = UniquePath();
        File.WriteAllText(path, text);
        tempFiles.Add(path);
        return path;
    }

    private sealed class LevelFilter(ILogger inner, LogLevel minimum) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= minimum;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                inner.Log(logLevel, eventId, state, exception, formatter);
            }
        }
    }
}
