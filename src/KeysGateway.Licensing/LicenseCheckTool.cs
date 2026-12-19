// fixed-text file: the command-line contract of the installers (arguments, output keys and codes); the tool prints no localized text
using System.Globalization;
using System.Text;
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>
/// The pre-install licence check that the installers run: reads a key file (or standard input), checks it against this build
/// and prints <c>key=value</c> lines and an exit code. The output is for programs, never localized, and never contains key text.
/// </summary>
public static class LicenseCheckTool
{
    private const int UsageExitCode = 2;
    private const int ErrorExitCode = 1;

    private const string Usage = "usage: KeysGateway.LicenseCheck --key-file <path|-> [--type internal|public]";

    /// <summary>Runs the check for this build.</summary>
    /// <param name="args">The command-line arguments: <c>--key-file &lt;path|-&gt;</c> and optionally <c>--type internal|public</c>.</param>
    /// <param name="input">Standard input, read when the key file is <c>-</c>.</param>
    /// <param name="output">Where the <c>key=value</c> lines go.</param>
    /// <param name="error">Where usage errors and unexpected errors are reported.</param>
    /// <param name="time">The clock.</param>
    /// <returns>The exit code: 0 for a valid key, 10..18 for the outcomes, 2 for a usage error, 1 for an unexpected error.</returns>
    public static int Run(string[] args, Stream input, TextWriter output, TextWriter error, TimeProvider time) =>
        Run(args, input, output, error, time, LicenseChecker.Default);

    internal static int Run(string[] args, Stream input, TextWriter output, TextWriter error, TimeProvider time, LicenseChecker checker)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(checker);
        try
        {
            if (!TryParse(args, out string? keyFile, out LicenseKeyType? type))
            {
                error.Write(Usage + "\n");
                return UsageExitCode;
            }

            LicenseKeyFileContent content = string.Equals(keyFile, "-", StringComparison.Ordinal)
                ? LicenseKeyFile.Read(input, "-")
                : LicenseKeyFile.ReadConfigured(Directory.GetCurrentDirectory(), keyFile);
            LicenseCheckResult result = checker.Check(content, type, time);
            output.Write(Format(result));
            output.Flush();
            return ExitCode(result.Outcome);
        }
#pragma warning disable CA1031 // catch-all by design: any failure becomes exit code 1, and no message (it could carry key text) gets out
        catch (Exception ex)
#pragma warning restore CA1031
        {
            output.Write("outcome=error\n");
            error.Write(ex.GetType().Name + "\n"); // never the message: it could carry key text
            return ErrorExitCode;
        }
    }

    /// <summary>Gets the exit code of an outcome.</summary>
    /// <param name="outcome">The outcome.</param>
    /// <returns>The exit code.</returns>
    public static int ExitCode(LicenseOutcome outcome) => outcome switch
    {
        LicenseOutcome.Valid => 0,
        LicenseOutcome.Missing or LicenseOutcome.Unreadable or LicenseOutcome.Empty or LicenseOutcome.TooLarge => 10,
        LicenseOutcome.Corrupted => 11,
        LicenseOutcome.Unsupported => 12,
        LicenseOutcome.NotGenuine => 13,
        LicenseOutcome.Withdrawn => 14,
        LicenseOutcome.OtherProduct => 15,
        LicenseOutcome.UnknownType or LicenseOutcome.TypeMismatch => 16,
        LicenseOutcome.Expired => 17,
        LicenseOutcome.VersionNotCovered => 18,
        _ => throw new ArgumentOutOfRangeException(nameof(outcome)),
    };

    /// <summary>Replaces line breaks in a value by spaces, so that a value always stays on its line.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The value on one line.</returns>
    internal static string SingleLine(string value) =>
        value.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\r', ' ').Replace('\n', ' ');

    private static bool TryParse(string[] args, out string keyFile, out LicenseKeyType? type)
    {
        keyFile = string.Empty;
        type = null;
        bool haveFile = false;
        bool haveType = false;
        int i = 0;
        while (i < args.Length)
        {
            switch (args[i])
            {
                case "--key-file" when !haveFile && i + 1 < args.Length && args[i + 1].Length > 0:
                    keyFile = args[i + 1];
                    i += 2;
                    haveFile = true;
                    break;
                case "--type" when !haveType && i + 1 < args.Length:
                    switch (args[i + 1])
                    {
                        case "internal":
                            type = LicenseKeyType.InternalServer;
                            break;
                        case "public":
                            type = LicenseKeyType.PublicServer;
                            break;
                        default:
                            return false;
                    }

                    i += 2;
                    haveType = true;
                    break;
                default:
                    return false;
            }
        }

        return haveFile;
    }

    private static string Format(LicenseCheckResult result)
    {
        StringBuilder text = new();
        Add(text, "outcome", result.Outcome.ToCode());
        if (result.Report is { } report)
        {
            Add(text, "licensee", report.LicenseeName);
            Add(text, "type", TypeName(report.Type));
            Add(text, "seats", Number(report.Seats));
            Add(text, "latestMajor", report.LatestMajorVersion is { } major ? Number(major) : string.Empty);
            Add(text, "updatesUntil", Date(report.UpdatesUntil));
            Add(text, "expires", Date(report.ExpirationDate));
            Add(text, "term", report.Term.ToString().ToLowerInvariant());
            Add(text, "graceUntil", Date(report.GracePeriodLastDay));
            Add(text, "evaluation", Bool(report.IsEvaluation));
            Add(text, "releaseDateLimit", Date(report.ReleaseDateLimit));
            Add(text, "clockBehind", Bool(report.ClockBehind));
            Add(text, "localToday", Date(report.LocalToday));
            Add(text, "effectiveToday", Date(report.EffectiveToday));
            return text.ToString();
        }

        Add(text, "detail", result.Detail ?? string.Empty);
        if (result.Outcome == LicenseOutcome.Expired)
        {
            Add(text, "expired", Date(result.ExpirationDate));
        }

        if (result.LicenseTypeId is { } typeId)
        {
            Add(text, "licenseType", Number(typeId));
        }

        if (result.Outcome == LicenseOutcome.VersionNotCovered)
        {
            Add(text, "versionFailures", Failures(result.VersionFailures));
            Add(text, "minimumMajor", result.MinimumMajorVersion is { } min ? Number(min) : string.Empty);
            Add(text, "majorLimit", result.MajorVersionLimit is { } limit ? Number(limit) : string.Empty);
            Add(text, "releaseDateLimit", Date(result.ReleaseDateLimit));
            Add(text, "buildMajor", Number(result.BuildMajorVersion));
            Add(text, "buildReleaseDate", Date(result.BuildReleaseDate));
        }

        if (result.FileErrorType is { } fileError)
        {
            Add(text, "fileError", fileError);
        }

        return text.ToString();
    }

    private static void Add(StringBuilder text, string key, string value) => text.Append(key).Append('=').Append(SingleLine(value)).Append('\n');

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Bool(bool value) => value ? "true" : "false";

    private static string Date(DateOnly? value) => value?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? string.Empty;

    private static string TypeName(LicenseKeyType type) => type == LicenseKeyType.PublicServer ? "public" : "internal";

    private static string Failures(VersionCoverageFailures failures)
    {
        List<string> codes = [];
        if (failures.HasFlag(VersionCoverageFailures.BelowMinimumMajorVersion))
        {
            codes.Add("below-minimum");
        }

        if (failures.HasFlag(VersionCoverageFailures.MajorVersionLimitReached))
        {
            codes.Add("limit-reached");
        }

        if (failures.HasFlag(VersionCoverageFailures.ReleasedAfterDateLimit))
        {
            codes.Add("released-after-limit");
        }

        return string.Join(',', codes);
    }
}
