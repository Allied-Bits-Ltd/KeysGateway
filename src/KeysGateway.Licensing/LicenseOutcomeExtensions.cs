namespace KeysGateway.Licensing;

/// <summary>Conversions for <see cref="LicenseOutcome"/>.</summary>
public static class LicenseOutcomeExtensions
{
    /// <summary>Gets the stable kebab-case code of an outcome, for logs, output and exit-code tables.</summary>
    /// <param name="outcome">The outcome.</param>
    /// <returns>The code, such as <c>not-genuine</c>.</returns>
    public static string ToCode(this LicenseOutcome outcome) => outcome switch
    {
        LicenseOutcome.Valid => "valid",
        LicenseOutcome.Missing => "missing",
        LicenseOutcome.Unreadable => "unreadable",
        LicenseOutcome.Empty => "empty",
        LicenseOutcome.TooLarge => "too-large",
        LicenseOutcome.Corrupted => "corrupted",
        LicenseOutcome.Unsupported => "unsupported",
        LicenseOutcome.NotGenuine => "not-genuine",
        LicenseOutcome.Withdrawn => "withdrawn",
        LicenseOutcome.OtherProduct => "other-product",
        LicenseOutcome.UnknownType => "unknown-type",
        LicenseOutcome.TypeMismatch => "type-mismatch",
        LicenseOutcome.Expired => "expired",
        LicenseOutcome.VersionNotCovered => "version-not-covered",
        _ => throw new ArgumentOutOfRangeException(nameof(outcome)),
    };
}
