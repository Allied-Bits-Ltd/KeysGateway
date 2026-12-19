using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>The values to show about a valid licence.</summary>
/// <param name="LicenseeName">The name of the licensee.</param>
/// <param name="Type">The licence type.</param>
/// <param name="Seats">The seats: -1 unlimited worldwide, 0 unlimited within one country, otherwise a count.</param>
/// <param name="LatestMajorVersion">The latest major version the licence covers, or <see langword="null"/> for any.</param>
/// <param name="UpdatesUntil">The last day of update eligibility, or <see langword="null"/> when unlimited.</param>
/// <param name="Term">Whether the licence is perpetual, active or in its grace period.</param>
/// <param name="ExpirationDate">The expiration date, or <see langword="null"/> for a perpetual licence.</param>
/// <param name="GracePeriodLastDay">The last day of the grace period when <paramref name="Term"/> is a grace period.</param>
/// <param name="ReleaseDateLimit">The latest release date that the licence covers, when set.</param>
/// <param name="IsEvaluation">Whether this is an evaluation licence.</param>
/// <param name="ClockBehind">Whether the clock is behind the issue date or the build's release date.</param>
/// <param name="LocalToday">The local date.</param>
/// <param name="EffectiveToday">The date the term was evaluated at.</param>
public sealed record LicenseReport(
    string LicenseeName,
    LicenseKeyType Type,
    int Seats,
    int? LatestMajorVersion,
    DateOnly? UpdatesUntil,
    LicenseTermStatus Term,
    DateOnly? ExpirationDate,
    DateOnly? GracePeriodLastDay,
    DateOnly? ReleaseDateLimit,
    bool IsEvaluation,
    bool ClockBehind,
    DateOnly LocalToday,
    DateOnly EffectiveToday);
