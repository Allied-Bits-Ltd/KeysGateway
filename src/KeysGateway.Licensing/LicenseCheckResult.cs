using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>
/// What checking a licence key found: the outcome, the report for a valid key, and the details that go to the log.
/// Never holds the key text.
/// </summary>
public sealed class LicenseCheckResult
{
    /// <summary>Gets the outcome.</summary>
    public required LicenseOutcome Outcome { get; init; }

    /// <summary>Gets where the key came from: the file path, or <c>-</c> for standard input.</summary>
    public required string Source { get; init; }

    /// <summary>Gets the LicenseKeyLib detail code of a failed validation; <see langword="null"/> otherwise.</summary>
    public string? Detail { get; init; }

    /// <summary>Gets the number of bytes read from the file, or its length when it was not read; 0 when there is no file.</summary>
    public long FileLength { get; init; }

    /// <summary>Gets the exception type name when the file could not be read.</summary>
    public string? FileErrorType { get; init; }

    /// <summary>Gets the licence ID, only when it can be trusted: the key is authentic, or withdrawn.</summary>
    public ulong? TrustedLicenseId { get; init; }

    /// <summary>Gets the thumbprint of the signer certificate, when known.</summary>
    public string? SignerThumbprint { get; init; }

    /// <summary>Gets the thumbprint of the root the signer chains to, for an authentic key.</summary>
    public string? RootThumbprint { get; init; }

    /// <summary>Gets the licence type the caller required, or <see langword="null"/> when either was acceptable.</summary>
    public LicenseKeyType? ExpectedType { get; init; }

    /// <summary>Gets the licence type ID of an authentic key.</summary>
    public int? LicenseTypeId { get; init; }

    /// <summary>Gets the expiration date of an authentic key, if it has one.</summary>
    public DateOnly? ExpirationDate { get; init; }

    /// <summary>Gets where the clock stands against the licence term, for an authentic key.</summary>
    public LicenseTermStatus? Term { get; init; }

    /// <summary>Gets whether the local date is within the update eligibility of an authentic key. Never a reason to refuse.</summary>
    public bool? IsUpdateEligible { get; init; }

    /// <summary>Gets why the build is not covered; <see cref="VersionCoverageFailures.None"/> otherwise.</summary>
    public VersionCoverageFailures VersionFailures { get; init; }

    /// <summary>Gets the minimum major version of an authentic key, if set.</summary>
    public int? MinimumMajorVersion { get; init; }

    /// <summary>Gets the major version limit (exclusive) of an authentic key, if set.</summary>
    public int? MajorVersionLimit { get; init; }

    /// <summary>Gets the release date limit of an authentic key, if set.</summary>
    public DateOnly? ReleaseDateLimit { get; init; }

    /// <summary>Gets the major version of this build.</summary>
    public required int BuildMajorVersion { get; init; }

    /// <summary>Gets the release date of this build.</summary>
    public required DateOnly BuildReleaseDate { get; init; }

    /// <summary>Gets the report; set only when the outcome is <see cref="LicenseOutcome.Valid"/>.</summary>
    public LicenseReport? Report { get; init; }

    /// <summary>Gets how long the check took, in milliseconds.</summary>
    public double ElapsedMs { get; init; }
}
