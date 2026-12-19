using System.Globalization;
using AlliedBits.LicenseKeyLib;
using KeysGateway.Licensing.Translations;

namespace KeysGateway.Licensing;

/// <summary>
/// The localized words and lines that describe a licence check: for the log events and for the <c>license check</c> command.
/// Never contains the key text.
/// </summary>
public static class LicenseText
{
    /// <summary>Gets the name of a licence type.</summary>
    /// <param name="type">The type.</param>
    /// <returns>The localized name, for example Internal Server.</returns>
    public static string TypeName(LicenseKeyType type) => type switch
    {
        LicenseKeyType.InternalServer => LicensingMessages.LicenseTypeInternalServer.CurrentValue,
        LicenseKeyType.PublicServer => LicensingMessages.LicenseTypePublicServer.CurrentValue,
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    /// <summary>Gets the text for a number of seats.</summary>
    /// <param name="seats">The seats: -1 unlimited worldwide, 0 unlimited within one country, otherwise a count.</param>
    /// <returns>The localized text, or the number.</returns>
    public static string Seats(int seats) => seats switch
    {
        < 0 => LicensingMessages.LicenseUnlimited.CurrentValue,
        0 => LicensingMessages.LicenseSeatsUnlimitedInCountry.CurrentValue,
        _ => seats.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>Describes a check result in lines: all fields of a valid key, the reason of a refusal, or that there is no key.</summary>
    /// <param name="result">The result.</param>
    /// <returns>The localized text, lines separated by the platform's line break.</returns>
    public static string Describe(LicenseCheckResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.Outcome == LicenseOutcome.Missing)
        {
            return LicensingMessages.LicenseMissing.CurrentValue;
        }

        List<string> lines = [];
        if (result.Report is { } report)
        {
            lines.Add(LicensingMessages.LicenseLineValid.Filled(result.Source));
            lines.Add(LicensingMessages.LicenseLineLicensee.Filled(report.LicenseeName));
            lines.Add(LicensingMessages.LicenseLineType.Filled(TypeName(report.Type)));
            lines.Add(LicensingMessages.LicenseLineSeats.Filled(Seats(report.Seats)));
            lines.Add(LicensingMessages.LicenseLineLatestMajor.Filled(LatestMajor(report.LatestMajorVersion)));
            lines.Add(LicensingMessages.LicenseLineUpdatesUntil.Filled(UpdatesUntil(report.UpdatesUntil)));
            lines.Add(LicensingMessages.LicenseLineTerm.Filled(Term(report)));
            if (report.ReleaseDateLimit is { } limit)
            {
                lines.Add(LicensingMessages.LicenseLineReleaseDateLimit.Filled(Iso(limit)));
            }

            if (report.IsEvaluation)
            {
                lines.Add(LicensingMessages.LicenseLineEvaluation.CurrentValue);
            }

            if (report.ClockBehind)
            {
                lines.Add(LicensingMessages.LicenseLineClockBehind.Filled(Iso(report.LocalToday), Iso(report.EffectiveToday)));
            }
        }
        else
        {
            lines.Add(LicensingMessages.LicenseLineRefused.Filled(result.Source, Reason(result)));
            if (result.Detail is { } detail)
            {
                lines.Add(LicensingMessages.LicenseLineDetail.Filled(detail));
            }

            if (result.FileErrorType is { } errorType)
            {
                lines.Add(LicensingMessages.LicenseLineErrorType.Filled(errorType));
            }
        }

        return string.Join(Environment.NewLine, lines);
    }

    /// <summary>Formats a date as <c>yyyy-MM-dd</c>, whatever the culture.</summary>
    /// <param name="date">The date.</param>
    /// <returns>The text.</returns>
    internal static string Iso(DateOnly date) => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Gets the text for the latest major version of a licence.</summary>
    /// <param name="latest">The latest major version, or <see langword="null"/> for any.</param>
    /// <returns>The text.</returns>
    internal static string LatestMajor(int? latest) =>
        latest is { } version ? version.ToString(CultureInfo.InvariantCulture) : LicensingMessages.LicenseAny.CurrentValue;

    /// <summary>Gets the text for the last day of update eligibility.</summary>
    /// <param name="until">The last day, or <see langword="null"/> for no limit.</param>
    /// <returns>The text.</returns>
    internal static string UpdatesUntil(DateOnly? until) =>
        until is { } date ? Iso(date) : LicensingMessages.LicenseUnlimited.CurrentValue;

    /// <summary>Gets the text for the term of a valid licence.</summary>
    /// <param name="report">The report.</param>
    /// <returns>The text: perpetual, expires on a date, or the grace period.</returns>
    internal static string Term(LicenseReport report) => report.Term switch
    {
        LicenseTermStatus.GracePeriod when report.GracePeriodLastDay is { } last => LicensingMessages.LicenseTermGrace.Filled(Iso(last)),
        _ when report.ExpirationDate is { } expires => LicensingMessages.LicenseTermExpires.Filled(Iso(expires)),
        _ => LicensingMessages.LicenseTermPerpetual.CurrentValue,
    };

    /// <summary>Gets the reason why a key was refused.</summary>
    /// <param name="result">The result; its outcome must not be <see cref="LicenseOutcome.Valid"/>.</param>
    /// <returns>The localized reason, without a final period.</returns>
    internal static string Reason(LicenseCheckResult result) => result.Outcome switch
    {
        LicenseOutcome.Missing => LicensingMessages.LicenseMissing.CurrentValue,
        LicenseOutcome.Unreadable => LicensingMessages.LicenseReasonUnreadable.CurrentValue,
        LicenseOutcome.Empty => LicensingMessages.LicenseReasonEmpty.CurrentValue,
        LicenseOutcome.TooLarge => LicensingMessages.LicenseReasonTooLarge.CurrentValue,
        LicenseOutcome.Corrupted => LicensingMessages.LicenseReasonCorrupted.CurrentValue,
        LicenseOutcome.Unsupported => LicensingMessages.LicenseReasonUnsupported.CurrentValue,
        LicenseOutcome.NotGenuine => LicensingMessages.LicenseReasonNotGenuine.CurrentValue,
        LicenseOutcome.Withdrawn => LicensingMessages.LicenseReasonWithdrawn.CurrentValue,
        LicenseOutcome.OtherProduct => LicensingMessages.LicenseReasonOtherProduct.CurrentValue,
        LicenseOutcome.UnknownType => LicensingMessages.LicenseReasonUnknownType.Filled(result.LicenseTypeId ?? 0),
        LicenseOutcome.TypeMismatch => LicensingMessages.LicenseReasonTypeMismatch.Filled(TypeNameOf(result.LicenseTypeId), TypeNameOf((int?)result.ExpectedType)),
        LicenseOutcome.Expired => LicensingMessages.LicenseReasonExpired.Filled(result.ExpirationDate is { } expired ? Iso(expired) : string.Empty),
        LicenseOutcome.VersionNotCovered => LicensingMessages.LicenseReasonVersionNotCovered.Filled(VersionFailures(result)),
        _ => throw new ArgumentOutOfRangeException(nameof(result)),
    };

    private static string TypeNameOf(int? typeId) =>
        typeId is { } id && Enum.IsDefined(typeof(LicenseKeyType), id) ? TypeName((LicenseKeyType)id) : string.Empty;

    private static string VersionFailures(LicenseCheckResult result)
    {
        List<string> failures = [];
        if (result.VersionFailures.HasFlag(VersionCoverageFailures.BelowMinimumMajorVersion))
        {
            failures.Add(LicensingMessages.LicenseVersionBelowMinimum.Filled(result.MinimumMajorVersion ?? 0, result.BuildMajorVersion));
        }

        if (result.VersionFailures.HasFlag(VersionCoverageFailures.MajorVersionLimitReached))
        {
            failures.Add(LicensingMessages.LicenseVersionLimitReached.Filled((result.MajorVersionLimit ?? 1) - 1, result.BuildMajorVersion));
        }

        if (result.VersionFailures.HasFlag(VersionCoverageFailures.ReleasedAfterDateLimit))
        {
            failures.Add(LicensingMessages.LicenseVersionReleasedAfterLimit.Filled(
                result.ReleaseDateLimit is { } limit ? Iso(limit) : string.Empty, Iso(result.BuildReleaseDate)));
        }

        return string.Join("; ", failures);
    }
}
