using System.Diagnostics;
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>Checks a licence key against the trust anchors and this build, and reports the outcome.</summary>
public sealed class LicenseChecker
{
    private readonly LicenseKeyValidator validator;
    private readonly int majorVersion;
    private readonly DateOnly releaseDate;

    internal LicenseChecker(LicenseTrustPolicy policy, int majorVersion, DateOnly releaseDate)
    {
        validator = new LicenseKeyValidator(policy);
        this.majorVersion = majorVersion;
        this.releaseDate = releaseDate;
    }

    /// <summary>Gets the checker for this build: the compiled-in trust anchors, major version and release date.</summary>
    public static LicenseChecker Default { get; } = new(LicensingTrust.Policy, BuildInfo.MajorVersion, BuildInfo.ReleaseDate);

    /// <summary>Checks the content of a licence key file.</summary>
    /// <param name="content">What was read from the file.</param>
    /// <param name="expectedType">The licence type the caller requires, or <see langword="null"/> for either.</param>
    /// <param name="clock">The clock; "today" is the date of its local time.</param>
    /// <returns>The result. Never throws for any key text.</returns>
    public LicenseCheckResult Check(LicenseKeyFileContent content, LicenseKeyType? expectedType, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(clock);
        long start = Stopwatch.GetTimestamp();

        LicenseOutcome? fileOutcome = content.Status switch
        {
            LicenseFileStatus.Read => null,
            LicenseFileStatus.Missing => LicenseOutcome.Missing,
            LicenseFileStatus.Unreadable => LicenseOutcome.Unreadable,
            LicenseFileStatus.Empty => LicenseOutcome.Empty,
            LicenseFileStatus.TooLarge => LicenseOutcome.TooLarge,
            _ => throw new ArgumentOutOfRangeException(nameof(content)),
        };
        if (fileOutcome is { } failed)
        {
            return new LicenseCheckResult
            {
                Outcome = failed,
                Source = content.Source,
                FileLength = content.Length,
                FileErrorType = content.ErrorType,
                BuildMajorVersion = majorVersion,
                BuildReleaseDate = releaseDate,
                ElapsedMs = Elapsed(start),
            };
        }

        LicenseValidationResult validation = validator.Validate(content.Text ?? string.Empty);
        if (validation.License is not { } license)
        {
            LicenseValidationStatus status = validation.Status;
            return new LicenseCheckResult
            {
                Outcome = OutcomeOf(status),
                Source = content.Source,
                FileLength = content.Length,
                Detail = validation.Detail,
                TrustedLicenseId = status is LicenseValidationStatus.Revoked or LicenseValidationStatus.SignerDistrusted ? validation.LicenseId : null,
                SignerThumbprint = validation.SignerThumbprint,
                BuildMajorVersion = majorVersion,
                BuildReleaseDate = releaseDate,
                ElapsedMs = Elapsed(start),
            };
        }

        LicenseData data = license.Data;
        LicenseEvaluation evaluation = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext
        {
            ProductId = BuildInfo.ProductId,
            MajorVersion = majorVersion,
            ReleaseDate = releaseDate,
            TimeProvider = clock,
        });

        bool typeKnown = Enum.IsDefined(typeof(LicenseKeyType), data.LicenseTypeId);
        LicenseOutcome outcome;
        if (!evaluation.ProductMatches)
        {
            outcome = LicenseOutcome.OtherProduct;
        }
        else if (!typeKnown)
        {
            outcome = LicenseOutcome.UnknownType;
        }
        else if (expectedType is { } expected && (int)expected != data.LicenseTypeId)
        {
            outcome = LicenseOutcome.TypeMismatch;
        }
        else if (evaluation.Term == LicenseTermStatus.Expired)
        {
            outcome = LicenseOutcome.Expired;
        }
        else if (!evaluation.IsVersionCovered)
        {
            outcome = LicenseOutcome.VersionNotCovered;
        }
        else
        {
            outcome = LicenseOutcome.Valid;
        }

        LicenseReport? report = null;
        if (outcome == LicenseOutcome.Valid)
        {
            report = new LicenseReport(
                data.LicenseeName,
                (LicenseKeyType)data.LicenseTypeId,
                data.Seats,
                data.MajorVersionLimit - 1,
                data.UpdateEligibilityEndDate,
                evaluation.Term,
                data.ExpirationDate,
                evaluation.GracePeriodLastDay,
                data.EligibleReleaseDateLimit,
                data.IsEvaluation,
                evaluation.ClockBehind,
                evaluation.LocalToday,
                evaluation.EffectiveToday);
        }

        return new LicenseCheckResult
        {
            Outcome = outcome,
            Source = content.Source,
            FileLength = content.Length,
            ExpectedType = expectedType,
            TrustedLicenseId = data.LicenseId,
            SignerThumbprint = license.SignerThumbprint,
            RootThumbprint = license.RootThumbprint,
            LicenseTypeId = data.LicenseTypeId,
            ExpirationDate = data.ExpirationDate,
            Term = evaluation.Term,
            IsUpdateEligible = evaluation.IsUpdateEligible,
            VersionFailures = evaluation.VersionFailures,
            MinimumMajorVersion = data.MinimumMajorVersion,
            MajorVersionLimit = data.MajorVersionLimit,
            ReleaseDateLimit = data.EligibleReleaseDateLimit ?? data.UpdateEligibilityEndDate,
            BuildMajorVersion = majorVersion,
            BuildReleaseDate = releaseDate,
            Report = report,
            ElapsedMs = Elapsed(start),
        };
    }

    private static LicenseOutcome OutcomeOf(LicenseValidationStatus status) => status switch
    {
        LicenseValidationStatus.Corrupted => LicenseOutcome.Corrupted,
        LicenseValidationStatus.Malformed
            or LicenseValidationStatus.UnsupportedFormatVersion
            or LicenseValidationStatus.UnsupportedAlgorithm
            or LicenseValidationStatus.UnsupportedCriticalField => LicenseOutcome.Unsupported,
        LicenseValidationStatus.SignerDistrusted or LicenseValidationStatus.Revoked => LicenseOutcome.Withdrawn,
        _ => LicenseOutcome.NotGenuine,
    };

    private static double Elapsed(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);
}
