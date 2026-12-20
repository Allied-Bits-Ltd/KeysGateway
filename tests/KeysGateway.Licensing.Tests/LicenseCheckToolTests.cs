using System.Text;
using AlliedBits.LicenseKeyLib;
using KeysGateway.TestUtilities;

namespace KeysGateway.Licensing.Tests;

// Keys are bearer credentials: tests compare outcomes and exit codes, and check that no key text reaches the output.
public sealed class LicenseCheckToolTests : IDisposable
{
    private static readonly DateOnly ReleaseDate = new(2027, 3, 1);

    private readonly TestLicensing licensing = new();

    public void Dispose() => licensing.Dispose();

    [Theory]
    [InlineData(LicenseOutcome.Valid, 0)]
    [InlineData(LicenseOutcome.Missing, 10)]
    [InlineData(LicenseOutcome.Unreadable, 10)]
    [InlineData(LicenseOutcome.Empty, 10)]
    [InlineData(LicenseOutcome.TooLarge, 10)]
    [InlineData(LicenseOutcome.Corrupted, 11)]
    [InlineData(LicenseOutcome.Unsupported, 12)]
    [InlineData(LicenseOutcome.NotGenuine, 13)]
    [InlineData(LicenseOutcome.Withdrawn, 14)]
    [InlineData(LicenseOutcome.OtherProduct, 15)]
    [InlineData(LicenseOutcome.UnknownType, 16)]
    [InlineData(LicenseOutcome.TypeMismatch, 16)]
    [InlineData(LicenseOutcome.Expired, 17)]
    [InlineData(LicenseOutcome.VersionNotCovered, 18)]
    public void Exit_code_of_each_outcome(LicenseOutcome outcome, int code) => Assert.Equal(code, LicenseCheckTool.ExitCode(outcome));

    [Fact]
    public void Every_outcome_has_an_exit_code()
    {
        foreach (LicenseOutcome outcome in Enum.GetValues<LicenseOutcome>())
        {
            Assert.InRange(LicenseCheckTool.ExitCode(outcome), 0, 18);
        }
    }

    [Fact]
    public void Valid_key_prints_every_value()
    {
        string key = licensing.Mint(TestLicensing.Data(
            seats: 7,
            expiration: new DateOnly(2027, 12, 1),
            cooldownDays: 30,
            updateEnd: new DateOnly(2027, 12, 31),
            releaseDateLimit: new DateOnly(2027, 9, 1),
            majorLimit: 3,
            evaluation: true));

        (int code, Dictionary<string, string> values, string error, string raw) = Run(key, "--key-file", "-");

        Assert.Equal(0, code);
        Assert.Equal(string.Empty, error);
        Assert.StartsWith("outcome=valid\n", raw, StringComparison.Ordinal);
        Assert.DoesNotContain('\r', raw);
        Assert.Equal("valid", values["outcome"]);
        Assert.Equal("Test Licensee Ltd.", values["licensee"]);
        Assert.Equal("internal", values["type"]);
        Assert.Equal("7", values["seats"]);
        Assert.Equal("2", values["latestMajor"]);
        Assert.Equal("2027-12-31", values["updatesUntil"]);
        Assert.Equal("2027-12-01", values["expires"]);
        Assert.Equal("active", values["term"]);
        Assert.Equal(string.Empty, values["graceUntil"]);
        Assert.Equal("true", values["evaluation"]);
        Assert.Equal("2027-09-01", values["releaseDateLimit"]);
        Assert.Equal("false", values["clockBehind"]);
        Assert.Equal("2027-06-01", values["localToday"]);
        Assert.Equal("2027-06-01", values["effectiveToday"]);
        Assert.Equal(14, values.Count);
    }

    [Fact]
    public void Perpetual_public_key_prints_empty_values_for_none()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(type: 2, seats: -1)), "--key-file", "-", "--type", "public");

        Assert.Equal(0, code);
        Assert.Equal("public", values["type"]);
        Assert.Equal("-1", values["seats"]);
        Assert.Equal("perpetual", values["term"]);
        Assert.Equal(string.Empty, values["latestMajor"]);
        Assert.Equal(string.Empty, values["updatesUntil"]);
        Assert.Equal(string.Empty, values["expires"]);
        Assert.Equal(string.Empty, values["releaseDateLimit"]);
        Assert.Equal("false", values["evaluation"]);
    }

    [Fact]
    public void Grace_period_prints_the_last_day()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(
            licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 5, 20), cooldownDays: 30)), "--key-file", "-");

        Assert.Equal(0, code);
        Assert.Equal("graceperiod", values["term"]);
        Assert.Equal("2027-06-19", values["graceUntil"]);
    }

    [Fact]
    public void Clock_behind_is_reported_on_a_valid_key()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(
            licensing.Mint(TestLicensing.Data()), TimeAt(2026, 1, 1), "--key-file", "-");

        Assert.Equal(0, code);
        Assert.Equal("true", values["clockBehind"]);
        Assert.Equal("2026-01-01", values["localToday"]);
        Assert.Equal("2027-03-01", values["effectiveToday"]);
    }

    [Fact]
    public void Key_file_from_a_path()
    {
        string path = Path.Combine(Path.GetTempPath(), "kg-check-" + Guid.NewGuid().ToString("N") + ".key");
        File.WriteAllText(path, licensing.Mint(TestLicensing.Data()));
        try
        {
            (int code, Dictionary<string, string> values, _, _) = Run(string.Empty, "--key-file", path, "--type", "internal");

            Assert.Equal(0, code);
            Assert.Equal("valid", values["outcome"]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Options_may_come_in_any_order()
    {
        (int code, _, _, _) = Run(licensing.Mint(TestLicensing.Data()), "--type", "internal", "--key-file", "-");

        Assert.Equal(0, code);
    }

    [Fact]
    public void Missing_file()
    {
        string path = Path.Combine(Path.GetTempPath(), "kg-check-missing-" + Guid.NewGuid().ToString("N") + ".key");

        (int code, Dictionary<string, string> values, _, _) = Run(string.Empty, "--key-file", path);

        Assert.Equal(10, code);
        Assert.Equal("missing", values["outcome"]);
        Assert.Equal(string.Empty, values["detail"]);
        Assert.False(values.ContainsKey("fileError"));
    }

    [Fact]
    public void Invalid_path_is_unreadable_with_the_error_type()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(string.Empty, "--key-file", "bad\0path");

        Assert.Equal(10, code);
        Assert.Equal("unreadable", values["outcome"]);
        Assert.Equal("ArgumentException", values["fileError"]);
    }

    [Fact]
    public void Empty_input()
    {
        (int code, Dictionary<string, string> values, _, _) = Run("  \n ", "--key-file", "-");

        Assert.Equal(10, code);
        Assert.Equal("empty", values["outcome"]);
    }

    [Fact]
    public void Too_large_input()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(new string('A', 200_000), "--key-file", "-");

        Assert.Equal(10, code);
        Assert.Equal("too-large", values["outcome"]);
    }

    [Fact]
    public void Corrupted_key()
    {
        (int code, Dictionary<string, string> values, _, _) = Run("not a licence key", "--key-file", "-");

        Assert.Equal(11, code);
        Assert.Equal("corrupted", values["outcome"]);
        Assert.False(string.IsNullOrEmpty(values["detail"]));
    }

    [Fact]
    public void Key_of_another_root_is_not_genuine()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(), TestSigner.OtherRoot), "--key-file", "-");

        Assert.Equal(13, code);
        Assert.Equal("not-genuine", values["outcome"]);
    }

    [Fact]
    public void Revoked_key_is_withdrawn()
    {
        LicenseChecker checker = new(licensing.PolicyRevoking(1001), 1, ReleaseDate);

        (int code, Dictionary<string, string> values, _, _) = Run(checker, licensing.Mint(TestLicensing.Data()), TimeAt(2027, 6, 1), "--key-file", "-");

        Assert.Equal(14, code);
        Assert.Equal("withdrawn", values["outcome"]);
    }

    [Fact]
    public void Key_for_another_product()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(product: 2)), "--key-file", "-");

        Assert.Equal(15, code);
        Assert.Equal("other-product", values["outcome"]);
    }

    [Fact]
    public void Unknown_type_prints_the_type_id()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(type: 3)), "--key-file", "-");

        Assert.Equal(16, code);
        Assert.Equal("unknown-type", values["outcome"]);
        Assert.Equal("3", values["licenseType"]);
    }

    [Fact]
    public void Type_mismatch()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(type: 2)), "--key-file", "-", "--type", "internal");

        Assert.Equal(16, code);
        Assert.Equal("type-mismatch", values["outcome"]);
        Assert.Equal("2", values["licenseType"]);
    }

    [Fact]
    public void Expired_key_prints_the_date()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 4, 1))), "--key-file", "-");

        Assert.Equal(17, code);
        Assert.Equal("expired", values["outcome"]);
        Assert.Equal("2027-04-01", values["expired"]);
    }

    [Fact]
    public void Version_not_covered_prints_the_limits()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(
            licensing.Mint(TestLicensing.Data(minimumMajor: 2, majorLimit: 3, releaseDateLimit: new DateOnly(2027, 1, 1))), "--key-file", "-");

        Assert.Equal(18, code);
        Assert.Equal("version-not-covered", values["outcome"]);
        Assert.Equal("below-minimum,released-after-limit", values["versionFailures"]);
        Assert.Equal("2", values["minimumMajor"]);
        Assert.Equal("3", values["majorLimit"]);
        Assert.Equal("2027-01-01", values["releaseDateLimit"]);
        Assert.Equal("1", values["buildMajor"]);
        Assert.Equal("2027-03-01", values["buildReleaseDate"]);
    }

    [Fact]
    public void Released_after_the_update_end_date_prints_that_date_as_the_limit()
    {
        (int code, Dictionary<string, string> values, _, _) = Run(
            licensing.Mint(TestLicensing.Data(updateEnd: new DateOnly(2027, 1, 1))), "--key-file", "-");

        Assert.Equal(18, code);
        Assert.Equal("released-after-limit", values["versionFailures"]);
        Assert.Equal("2027-01-01", values["releaseDateLimit"]);
        Assert.Equal("2027-03-01", values["buildReleaseDate"]);
    }

    [Theory]
    [InlineData]
    [InlineData("--type", "internal")]
    [InlineData("--key-file")]
    [InlineData("--key-file", "-", "--type", "other")]
    [InlineData("--key-file", "-", "--type")]
    [InlineData("--key-file", "-", "--bogus")]
    [InlineData("--key-file", "-", "positional")]
    [InlineData("--key-file", "-", "--key-file", "-")]
    [InlineData("--key-file", "-", "--type", "internal", "--type", "public")]
    public void Usage_errors(params string[] args)
    {
        (int code, _, string error, string raw) = Run(licensing.Mint(TestLicensing.Data()), args);

        Assert.Equal(2, code);
        Assert.Equal(string.Empty, raw);
        Assert.Contains("--key-file", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Unexpected_exception_exits_1_without_its_message()
    {
        using var input = new ThrowingStream();
        using StringWriter output = new();
        using StringWriter error = new();

        int code = LicenseCheckTool.Run(["--key-file", "-"], input, output, error, TimeAt(2027, 6, 1), Checker());

        Assert.Equal(1, code);
        Assert.Equal("outcome=error\n", output.ToString().Replace("\r", string.Empty, StringComparison.Ordinal));
        Assert.Contains(nameof(InvalidOperationException), error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret-message", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void No_key_text_in_output_or_error()
    {
        string key = licensing.Mint(TestLicensing.Data(type: 2));
        string compact = new(key.Where(c => !char.IsWhiteSpace(c)).ToArray());
        string probe = compact.Substring(20, 24);

        foreach (string[] args in new[] { new[] { "--key-file", "-" }, ["--key-file", "-", "--type", "internal"], ["--key-file", "-", "--bogus"] })
        {
            (_, _, string error, string raw) = Run(key, args);
            Assert.DoesNotContain(probe, raw + error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Line_breaks_in_a_value_are_replaced()
    {
        // The licensee name cannot hold them by format; the writer still guards every value.
        Assert.Equal("a b c", LicenseCheckTool.SingleLine("a\r\nb\nc"));
    }

    [Fact]
    public void Test_key_is_not_genuine_for_the_production_policy()
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(licensing.Mint(TestLicensing.Data())));
        using StringWriter output = new();

        using StringWriter errorWriter = new();
        int code = LicenseCheckTool.Run(["--key-file", "-"], input, output, errorWriter, TimeAt(2027, 6, 1));

        Assert.Equal(13, code);
        Assert.StartsWith("outcome=not-genuine", output.ToString(), StringComparison.Ordinal);
    }

    private static ManualTimeProvider TimeAt(int year, int month, int day) => new(new DateTimeOffset(year, month, day, 12, 0, 0, TimeSpan.Zero));

    private LicenseChecker Checker() => new(licensing.Policy, 1, ReleaseDate);

    private (int Code, Dictionary<string, string> Values, string Error, string Raw) Run(string stdin, params string[] args) =>
        Run(Checker(), stdin, TimeAt(2027, 6, 1), args);

    private (int Code, Dictionary<string, string> Values, string Error, string Raw) Run(string stdin, TimeProvider time, params string[] args) =>
        Run(Checker(), stdin, time, args);

    private static (int Code, Dictionary<string, string> Values, string Error, string Raw) Run(LicenseChecker checker, string stdin, TimeProvider time, params string[] args)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(stdin));
        using StringWriter output = new() { NewLine = "\n" };
        using StringWriter error = new() { NewLine = "\n" };
        int code = LicenseCheckTool.Run(args, input, output, error, time, checker);
        string raw = output.ToString();
        Dictionary<string, string> values = [];
        foreach (string line in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = line.IndexOf('=', StringComparison.Ordinal);
            values[line[..eq]] = line[(eq + 1)..];
        }

        return (code, values, error.ToString(), raw);
    }

    private sealed class ThrowingStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("secret-message");

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
