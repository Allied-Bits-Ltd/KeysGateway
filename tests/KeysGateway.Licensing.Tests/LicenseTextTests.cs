using System.Globalization;
using KeysGateway.Licensing.Translations;
using KeysGateway.TestUtilities;
using Tlumach;
using Tlumach.Validation;

namespace KeysGateway.Licensing.Tests;

[Collection(LicensingLanguage.Collection)]
public sealed class LicenseTextTests : IDisposable
{
    private static readonly DateOnly ReleaseDate = new(2027, 3, 1);

    private readonly TestLicensing licensing = new();

    public void Dispose()
    {
        licensing.Dispose();
        LicensingMessages.TranslationManager.CurrentCulture = CultureInfo.InvariantCulture;
    }

    [Fact]
    public void Seats_have_words_for_the_special_values()
    {
        Assert.Equal("unlimited", LicenseText.Seats(-1));
        Assert.Equal("unlimited within one country", LicenseText.Seats(0));
        Assert.Equal("7", LicenseText.Seats(7));
    }

    [Fact]
    public void Type_names_are_the_license_names()
    {
        Assert.Equal("Internal Server", LicenseText.TypeName(LicenseKeyType.InternalServer));
        Assert.Equal("Public Server", LicenseText.TypeName(LicenseKeyType.PublicServer));
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseText.TypeName((LicenseKeyType)0));
    }

    [Fact]
    public void German_texts_differ_from_English_and_a_regional_culture_falls_back()
    {
        string english = LicenseText.Seats(-1);
        foreach (string culture in new[] { "de", "de-AT", "de-CH" })
        {
            LicensingMessages.TranslationManager.CurrentCulture = CultureInfo.GetCultureInfo(culture);
            Assert.Equal("unbegrenzt", LicenseText.Seats(-1));
            Assert.Equal("unbegrenzt innerhalb eines Landes", LicenseText.Seats(0));
        }

        LicensingMessages.TranslationManager.CurrentCulture = CultureInfo.InvariantCulture;
        Assert.Equal(english, LicenseText.Seats(-1));
        Assert.NotEqual("unbegrenzt", english);
    }

    [Fact]
    public void Every_message_has_a_German_translation_with_the_same_placeholders()
    {
        string project = Path.Combine(RepositoryRoot(), "src", "KeysGateway.Licensing");
        string configuration = Path.Combine(project, "Translations", "LicensingMessages.cfg");

        var report = TranslationValidator.ValidateConfiguration(configuration, isGeneratorInput: true, project, projectItems: null, TestContext.Current.CancellationToken);

        List<string> problems = report.Messages
            .Where(m => m.Severity == ValidationSeverity.Error
                || m.Code is ValidationCodes.PlaceholderMismatch or ValidationCodes.KeyMissingFromTranslation or ValidationCodes.KeyNotInDefault)
            .Select(m => $"{m.Code} {m.Message}")
            .ToList();
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void A_valid_key_is_described_with_all_its_fields()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(
            seats: 0,
            majorLimit: 3,
            updateEnd: new DateOnly(2027, 12, 31),
            releaseDateLimit: new DateOnly(2027, 9, 1),
            expiration: new DateOnly(2028, 1, 1),
            evaluation: true,
            type: 2)));

        string[] lines = LicenseText.Describe(result).Split(Environment.NewLine);

        Assert.Equal(
        [
            "The license key in license.key is valid.",
            "Licensee: Test Licensee Ltd.",
            "License type: Public Server",
            "Seats: unlimited within one country",
            "Latest major version covered: 2",
            "Updates until: 2027-12-31",
            "Term: expires on 2028-01-01",
            "Covers builds released up to: 2027-09-01",
            "This is an evaluation license.",
        ],
        lines);
    }

    [Fact]
    public void A_perpetual_key_without_limits_is_described_with_words()
    {
        string text = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data(seats: -1))));

        Assert.Contains("Seats: unlimited", text, StringComparison.Ordinal);
        Assert.Contains("Latest major version covered: any", text, StringComparison.Ordinal);
        Assert.Contains("Updates until: unlimited", text, StringComparison.Ordinal);
        Assert.Contains("Term: perpetual", text, StringComparison.Ordinal);
        Assert.DoesNotContain("evaluation", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_grace_period_and_a_clock_behind_are_described()
    {
        string grace = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 5, 20), cooldownDays: 30))));
        string behind = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data()), clock: new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero))));

        Assert.Contains("Term: grace period until 2027-06-19", grace, StringComparison.Ordinal);
        Assert.Contains("the clock (2026-01-01) is behind", behind, StringComparison.Ordinal);
        Assert.Contains("as of 2027-03-01", behind, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refusal_is_described_with_its_reason_and_detail()
    {
        LicenseCheckResult result = Check(licensing.Mint(TestLicensing.Data(), TestSigner.OtherRoot));

        string[] lines = LicenseText.Describe(result).Split(Environment.NewLine);

        Assert.Equal("The license key in license.key was refused: The license key is not genuine: its digital signature is invalid or it was not issued by Allied Bits.", lines[0]);
        Assert.Equal($"Detail code: {result.Detail}", lines[1]);
    }

    [Fact]
    public void A_build_released_after_the_update_end_date_names_that_date()
    {
        string text = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data(updateEnd: new DateOnly(2027, 1, 1)))));

        Assert.Contains("the license covers builds released up to 2027-01-01, this build was released on 2027-03-01", text, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unreadable_file_is_described_with_the_exception_type()
    {
        LicenseCheckResult result = Checker().Check(
            new LicenseKeyFileContent(LicenseFileStatus.Unreadable, "license.key", null, nameof(UnauthorizedAccessException), 0), null, Clock());

        string[] lines = LicenseText.Describe(result).Split(Environment.NewLine);

        Assert.StartsWith("The license key in license.key was refused: The license key file could not be read", lines[0], StringComparison.Ordinal);
        Assert.Equal("Exception type: UnauthorizedAccessException", lines[1]);
    }

    [Fact]
    public void A_missing_key_is_described_with_the_missing_text_only()
    {
        LicenseCheckResult result = Checker().Check(new LicenseKeyFileContent(LicenseFileStatus.Missing, "license.key", null, null, 0), null, Clock());

        Assert.Equal("No license key found. The product may be used only for evaluation or under a non-commercial license", LicenseText.Describe(result));
    }

    [Fact]
    public void A_description_is_German_under_the_German_culture()
    {
        LicensingMessages.TranslationManager.CurrentCulture = CultureInfo.GetCultureInfo("de");

        string valid = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data(seats: 0, expiration: new DateOnly(2028, 1, 1)))));
        string refused = LicenseText.Describe(Check(licensing.Mint(TestLicensing.Data(expiration: new DateOnly(2027, 4, 1)))));

        Assert.Contains("Lizenznehmer: Test Licensee Ltd.", valid, StringComparison.Ordinal);
        Assert.Contains("Arbeitsplätze: unbegrenzt innerhalb eines Landes", valid, StringComparison.Ordinal);
        Assert.Contains("Laufzeit: läuft am 2028-01-01 ab", valid, StringComparison.Ordinal);
        Assert.Contains("Die Lizenz ist am 2027-04-01 abgelaufen.", refused, StringComparison.Ordinal);
    }

    private static ManualTimeProvider Clock() => new(new DateTimeOffset(2027, 6, 1, 12, 0, 0, TimeSpan.Zero));

    private static string RepositoryRoot()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "KeysGateway.slnx")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("KeysGateway.slnx not found above " + AppContext.BaseDirectory);
    }

    private LicenseChecker Checker() => new(licensing.Policy, 1, ReleaseDate);

    private LicenseCheckResult Check(string key, TimeProvider? clock = null) =>
        Checker().Check(new LicenseKeyFileContent(LicenseFileStatus.Read, "license.key", key, null, key.Length), null, clock ?? Clock());
}
