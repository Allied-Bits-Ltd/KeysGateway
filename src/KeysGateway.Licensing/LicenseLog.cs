using System.Globalization;
using AlliedBits.LicenseKeyLib;
using KeysGateway.Licensing.Translations;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Licensing;

/// <summary>Writes the log events of a licence check. No event holds the key text, or any part or encoding of it.</summary>
public static class LicenseLog
{
    /// <summary>The check runs at start-up.</summary>
    public const string StartupTrigger = "startup";

    /// <summary>The check runs because the configuration was reloaded.</summary>
    public const string ConfigurationReloadTrigger = "configuration-reload";

    /// <summary>The check runs because the key file appeared, changed or disappeared.</summary>
    public const string KeyFileChangedTrigger = "key-file-changed";

    /// <summary>The check runs for the <c>license check</c> command.</summary>
    public const string CommandTrigger = "command";

    private const string None = "-";

    /// <summary>Writes the events for a result: the Debug and Trace details, then the event that says what was found.</summary>
    /// <param name="logger">The logger.</param>
    /// <param name="result">The result of the check.</param>
    /// <param name="trigger">Why the check ran: <c>startup</c>, <c>configuration-reload</c>, <c>key-file-changed</c> or <c>command</c>.</param>
    public static void Write(ILogger logger, LicenseCheckResult result, string trigger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(trigger);

        if (logger.IsEnabled(LogLevel.Debug))
        {
            WriteDetails(logger, result, trigger);
        }

        switch (result.Outcome)
        {
            case LicenseOutcome.Valid:
                WriteValid(logger, result);
                break;
            case LicenseOutcome.Missing:
                logger.LogLicenseMissing();
                break;
            case LicenseOutcome.Unreadable or LicenseOutcome.Empty or LicenseOutcome.TooLarge:
                logger.LogLicenseFileUnusable(result.Source, result.Outcome.ToCode(), result.FileErrorType ?? None, LicenseText.Reason(result));
                break;
            default:
                logger.LogLicenseRefused(result.Source, result.Outcome.ToCode(), result.Detail ?? None, LicenseText.Reason(result));
                break;
        }
    }

    private static void WriteValid(ILogger logger, LicenseCheckResult result)
    {
        LicenseReport report = result.Report!;
        logger.LogLicenseValid(
            result.Source,
            report.LicenseeName,
            LicenseText.TypeName(report.Type),
            report.IsEvaluation ? LicensingMessages.LicenseEvaluationSuffix.CurrentValue : string.Empty,
            LicenseText.Seats(report.Seats),
            LicenseText.LatestMajor(report.LatestMajorVersion),
            LicenseText.UpdatesUntil(report.UpdatesUntil),
            LicenseText.Term(report));
        if (report.Term == LicenseTermStatus.GracePeriod && report.GracePeriodLastDay is { } last)
        {
            logger.LogLicenseGracePeriod(LicenseText.Iso(last));
        }

        if (report.ClockBehind)
        {
            logger.LogLicenseClockBehind(LicenseText.Iso(report.LocalToday), LicenseText.Iso(report.EffectiveToday));
        }
    }

    private static void WriteDetails(ILogger logger, LicenseCheckResult result, string trigger)
    {
        logger.LogLicenseCheckStarted(trigger, result.Source);
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogLicenseFileRead(result.Source, FileStatus(result.Outcome), result.FileLength);
        }

        if (result.Outcome is LicenseOutcome.Missing or LicenseOutcome.Unreadable or LicenseOutcome.Empty or LicenseOutcome.TooLarge)
        {
            return;
        }

        logger.LogLicenseValidated(
            result.Outcome.ToCode(),
            result.Detail ?? None,
            result.TrustedLicenseId?.ToString(CultureInfo.InvariantCulture) ?? None,
            result.SignerThumbprint ?? None,
            result.RootThumbprint ?? None);
        if (result.Term is { } term)
        {
            logger.LogLicenseEvaluated(
                TermCode(term),
                VersionFailureCodes(result.VersionFailures),
                result.IsUpdateEligible == true ? "eligible" : "not-eligible",
                result.ElapsedMs);
        }
    }

    private static string FileStatus(LicenseOutcome outcome) => outcome switch
    {
        LicenseOutcome.Missing or LicenseOutcome.Unreadable or LicenseOutcome.Empty or LicenseOutcome.TooLarge => outcome.ToCode(),
        _ => "read",
    };

    private static string TermCode(LicenseTermStatus term) => term switch
    {
        LicenseTermStatus.Perpetual => "perpetual",
        LicenseTermStatus.Active => "active",
        LicenseTermStatus.GracePeriod => "grace-period",
        _ => "expired",
    };

    private static string VersionFailureCodes(VersionCoverageFailures failures)
    {
        if (failures == VersionCoverageFailures.None)
        {
            return "none";
        }

        List<string> codes = [];
        if (failures.HasFlag(VersionCoverageFailures.BelowMinimumMajorVersion))
        {
            codes.Add("below-minimum-major");
        }

        if (failures.HasFlag(VersionCoverageFailures.MajorVersionLimitReached))
        {
            codes.Add("major-limit-reached");
        }

        if (failures.HasFlag(VersionCoverageFailures.ReleasedAfterDateLimit))
        {
            codes.Add("released-after-date-limit");
        }

        return string.Join(",", codes);
    }
}
