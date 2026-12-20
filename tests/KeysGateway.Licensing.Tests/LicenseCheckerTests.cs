using AlliedBits.LicenseKeyLib;
using KeysGateway.TestUtilities;

namespace KeysGateway.Licensing.Tests;

// Keys are bearer credentials: tests compare outcomes and enums, never key strings, so a failure cannot print one.
public sealed class LicenseCheckerTests : IDisposable
{
    private static readonly DateOnly ReleaseDate = new(2027, 3, 1);

    private readonly TestLicensing licensing = new();

    public void Dispose() => licensing.Dispose();

    [Fact]
    public void Valid_internal_key()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data()));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.NotNull(result.Report);
        Assert.Equal("Test Licensee Ltd.", result.Report.LicenseeName);
        Assert.Equal(LicenseKeyType.InternalServer, result.Report.Type);
        Assert.Equal(5, result.Report.Seats);
        Assert.Equal(1, result.BuildMajorVersion);
        Assert.Equal(ReleaseDate, result.BuildReleaseDate);
        Assert.Equal(1001UL, result.TrustedLicenseId);
        Assert.NotNull(result.SignerThumbprint);
        Assert.NotNull(result.RootThumbprint);
        Assert.Equal(1, result.LicenseTypeId);
        Assert.True(result.ElapsedMs >= 0);
        Assert.Equal("license.key", result.Source);
    }

    [Theory]
    [InlineData(3, 2)]
    [InlineData(null, null)]
    public void Latest_major_is_limit_minus_one(int? limit, int? latest)
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(majorLimit: limit)));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(latest, result.Report!.LatestMajorVersion);
    }

    [Fact]
    public void Updates_until_and_release_limit_are_reported()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(
            updateEnd: new DateOnly(2027, 12, 31),
            releaseDateLimit: new DateOnly(2027, 9, 1))));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(new DateOnly(2027, 12, 31), result.Report!.UpdatesUntil);
        Assert.Equal(new DateOnly(2027, 9, 1), result.Report.ReleaseDateLimit);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(250)]
    public void Seats_pass_through_unchanged(int seats)
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(seats: seats)));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(seats, result.Report!.Seats);
    }

    [Fact]
    public void Active_key_reports_its_expiration()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2028, 1, 1))));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(LicenseTermStatus.Active, result.Report!.Term);
        Assert.Equal(new DateOnly(2028, 1, 1), result.Report.ExpirationDate);
        Assert.Null(result.Report.GracePeriodLastDay);
    }

    [Fact]
    public void Grace_period_is_valid_with_last_day()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 5, 20), cooldownDays: 30)));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(LicenseTermStatus.GracePeriod, result.Report!.Term);
        Assert.Equal(new DateOnly(2027, 6, 19), result.Report.GracePeriodLastDay);
        Assert.Equal(new DateOnly(2027, 5, 20), result.Report.ExpirationDate);
    }

    [Fact]
    public void Expired_key()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 4, 1))));

        Assert.Equal(LicenseOutcome.Expired, result.Outcome);
        Assert.Equal(new DateOnly(2027, 4, 1), result.ExpirationDate);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Perpetual_key()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data()));

        Assert.Equal(LicenseTermStatus.Perpetual, result.Report!.Term);
        Assert.Null(result.Report.ExpirationDate);
        Assert.Null(result.Report.GracePeriodLastDay);
    }

    [Fact]
    public void Clock_behind_is_valid_with_flag()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data()), clock: ClockAt(2026, 1, 1));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.True(result.Report!.ClockBehind);
        Assert.Equal(new DateOnly(2026, 1, 1), result.Report.LocalToday);
        Assert.Equal(ReleaseDate, result.Report.EffectiveToday);
    }

    [Fact]
    public void Clock_in_order_is_not_flagged()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data()));

        Assert.False(result.Report!.ClockBehind);
        Assert.Equal(new DateOnly(2027, 6, 1), result.Report.LocalToday);
        Assert.Equal(new DateOnly(2027, 6, 1), result.Report.EffectiveToday);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Evaluation_flag_is_reported(bool evaluation)
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(evaluation: evaluation)));

        Assert.Equal(evaluation, result.Report!.IsEvaluation);
    }

    [Fact]
    public void Other_product()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(product: 2)));

        Assert.Equal(LicenseOutcome.OtherProduct, result.Outcome);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Unknown_type()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(type: 3)), LicenseKeyType.InternalServer);

        Assert.Equal(LicenseOutcome.UnknownType, result.Outcome);
        Assert.Equal(3, result.LicenseTypeId);
    }

    [Fact]
    public void Other_product_is_decided_before_unknown_type()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(type: 3, product: 2)));

        Assert.Equal(LicenseOutcome.OtherProduct, result.Outcome);
    }

    [Fact]
    public void Type_mismatch()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(type: 2)), LicenseKeyType.InternalServer);

        Assert.Equal(LicenseOutcome.TypeMismatch, result.Outcome);
        Assert.Equal(2, result.LicenseTypeId);
    }

    [Fact]
    public void Type_mismatch_is_decided_before_expiry()
    {
        LicenseCheckResult result = Check(
            licensing.Mint(TestLicensing.Data(type: 2, expiration: new DateOnly(2027, 4, 1))),
            LicenseKeyType.InternalServer);

        Assert.Equal(LicenseOutcome.TypeMismatch, result.Outcome);
    }

    [Theory]
    [InlineData(1, LicenseKeyType.InternalServer)]
    [InlineData(2, LicenseKeyType.PublicServer)]
    public void No_expected_type_accepts_both_types(int type, LicenseKeyType reported)
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(type: type)));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(reported, result.Report!.Type);
    }

    [Fact]
    public void Matching_expected_type_is_valid()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(type: 2)), LicenseKeyType.PublicServer);

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
    }

    [Fact]
    public void Version_not_covered_below_minimum_major()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(minimumMajor: 2)));

        Assert.Equal(LicenseOutcome.VersionNotCovered, result.Outcome);
        Assert.Equal(VersionCoverageFailures.BelowMinimumMajorVersion, result.VersionFailures);
        Assert.Equal(2, result.MinimumMajorVersion);
        Assert.Equal(1, result.BuildMajorVersion);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Version_not_covered_major_limit_reached()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(majorLimit: 1)));

        Assert.Equal(LicenseOutcome.VersionNotCovered, result.Outcome);
        Assert.Equal(VersionCoverageFailures.MajorVersionLimitReached, result.VersionFailures);
        Assert.Equal(1, result.MajorVersionLimit);
    }

    [Fact]
    public void Version_not_covered_released_after_date_limit()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(releaseDateLimit: new DateOnly(2027, 1, 1))));

        Assert.Equal(LicenseOutcome.VersionNotCovered, result.Outcome);
        Assert.Equal(VersionCoverageFailures.ReleasedAfterDateLimit, result.VersionFailures);
        Assert.Equal(new DateOnly(2027, 1, 1), result.ReleaseDateLimit);
        Assert.Equal(ReleaseDate, result.BuildReleaseDate);
    }

    [Fact]
    public void Released_after_the_update_end_date_reports_that_date_as_the_limit()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(updateEnd: new DateOnly(2027, 1, 1))));

        Assert.Equal(LicenseOutcome.VersionNotCovered, result.Outcome);
        Assert.Equal(VersionCoverageFailures.ReleasedAfterDateLimit, result.VersionFailures);
        Assert.Equal(new DateOnly(2027, 1, 1), result.ReleaseDateLimit);
    }

    [Fact]
    public void Expiry_is_decided_before_version()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 4, 1), minimumMajor: 2)));

        Assert.Equal(LicenseOutcome.Expired, result.Outcome);
    }

    [Fact]
    public void Update_eligibility_ended_is_still_valid()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(updateEnd: new DateOnly(2027, 4, 1))));

        Assert.Equal(LicenseOutcome.Valid, result.Outcome);
        Assert.Equal(new DateOnly(2027, 4, 1), result.Report!.UpdatesUntil);
    }

    [Fact]
    public void Signed_by_other_root()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(), TestSigner.OtherRoot));

        Assert.Equal(LicenseOutcome.NotGenuine, result.Outcome);
        Assert.False(string.IsNullOrEmpty(result.Detail));
        Assert.Null(result.TrustedLicenseId);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Signer_without_eku()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(), TestSigner.WithoutEku));

        Assert.Equal(LicenseOutcome.NotGenuine, result.Outcome);
        Assert.Null(result.TrustedLicenseId);
    }

    [Fact]
    public void Altered_key()
    {
        string key = licensing.Mint(TestLicensing.Data());
        char[] chars = key.ToCharArray();
        chars[40] = chars[40] == 'A' ? 'B' : 'A';

        LicenseCheckResult result = Check(new string(chars));

        Assert.NotEqual(LicenseOutcome.Valid, result.Outcome);
        Assert.Contains(result.Outcome, new[] { LicenseOutcome.Corrupted, LicenseOutcome.NotGenuine });
        Assert.Null(result.Report);
    }

    [Fact]
    public void Revoked_key_is_withdrawn_with_trusted_id()
    {
        LicenseChecker checker = new(licensing.PolicyRevoking(1001), 1, ReleaseDate);

        LicenseCheckResult result = checker.Check(Content(licensing.Mint(TestLicensing.Data())), null, ClockAt(2027, 6, 1));

        Assert.Equal(LicenseOutcome.Withdrawn, result.Outcome);
        Assert.Equal(1001UL, result.TrustedLicenseId);
        Assert.NotNull(result.SignerThumbprint);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Corrupted_key_has_no_licence_id()
    {
        LicenseCheckResult result = Check("not a licence key");

        Assert.Equal(LicenseOutcome.Corrupted, result.Outcome);
        Assert.Null(result.TrustedLicenseId);
        Assert.False(string.IsNullOrEmpty(result.Detail));
    }

    [Theory]
    [InlineData("License key: {0}")]
    [InlineData("> {0}")]
    public void Surrounding_text_is_corrupted(string template)
    {
        string key = licensing.Mint(TestLicensing.Data());

        LicenseCheckResult result = Check(string.Format(System.Globalization.CultureInfo.InvariantCulture, template, key));

        Assert.Equal(LicenseOutcome.Corrupted, result.Outcome);
    }

    [Fact]
    public void Text_forms_are_accepted()
    {
        LicenseData data = TestLicensing.Data();
        string single = licensing.Mint(data);
        string grouped = licensing.Mint(data, format: new LicenseKeyTextFormat { UseGroups = true, LineWidth = 60 });
        string wrapped = licensing.Mint(data, format: new LicenseKeyTextFormat { LineWidth = 64 });
        string lower = single.ToLowerInvariant();
        string padded = "\r\n  " + single + "  \r\n";

        Assert.Contains('\n', grouped);
        Assert.Contains('-', grouped);
        Assert.Contains('\n', wrapped);
        Assert.Equal(
            [LicenseOutcome.Valid, LicenseOutcome.Valid, LicenseOutcome.Valid, LicenseOutcome.Valid, LicenseOutcome.Valid],
            new[] { single, grouped, wrapped, lower, padded }.Select(text => Check(text).Outcome));
    }

    [Fact]
    public void Key_over_1200_characters_is_accepted()
    {
        string key = licensing.Mint(TestLicensing.Data(licensee: new string('L', 256), orderInformation: new string('O', 256)));

        Assert.True(key.Length > 1200);
        Assert.Equal(LicenseOutcome.Valid, Check(key).Outcome);
    }

    [Theory]
    [InlineData(LicenseFileStatus.Missing, LicenseOutcome.Missing)]
    [InlineData(LicenseFileStatus.Unreadable, LicenseOutcome.Unreadable)]
    [InlineData(LicenseFileStatus.Empty, LicenseOutcome.Empty)]
    [InlineData(LicenseFileStatus.TooLarge, LicenseOutcome.TooLarge)]
    public void File_statuses_map_to_outcomes(LicenseFileStatus status, LicenseOutcome outcome)
    {
        LicenseKeyFileContent content = new(status, "x/license.key", null, status == LicenseFileStatus.Unreadable ? "UnauthorizedAccessException" : null, 0);

        LicenseCheckResult result = Checker().Check(content, null, ClockAt(2027, 6, 1));

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal("x/license.key", result.Source);
        Assert.Null(result.Detail);
        Assert.Equal(status == LicenseFileStatus.Unreadable ? "UnauthorizedAccessException" : null, result.FileErrorType);
        Assert.Null(result.Report);
    }

    [Fact]
    public void Default_checker_refuses_a_test_key()
    {
        LicenseCheckResult result = LicenseChecker.Default.Check(Content(licensing.Mint(TestLicensing.Data())), null, ClockAt(2027, 6, 1));

        Assert.Equal(LicenseOutcome.NotGenuine, result.Outcome);
    }

    [Fact]
    public void Outcome_codes()
    {
        Assert.Equal(
            "valid,missing,unreadable,empty,too-large,corrupted,unsupported,not-genuine,withdrawn,other-product,unknown-type,type-mismatch,expired,version-not-covered",
            string.Join(',', Enum.GetValues<LicenseOutcome>().Select(o => o.ToCode())));
    }

    private static ManualTimeProvider ClockAt(int year, int month, int day) => new(new DateTimeOffset(year, month, day, 12, 0, 0, TimeSpan.Zero));

    private static LicenseKeyFileContent Content(string key) => new(LicenseFileStatus.Read, "license.key", key, null, key.Length);

    private LicenseChecker Checker() => new(licensing.Policy, 1, ReleaseDate);

    private LicenseCheckResult Check(string key, LicenseKeyType? expectedType = null, TimeProvider? clock = null) =>
        Checker().Check(Content(key), expectedType, clock ?? ClockAt(2027, 6, 1));
}
