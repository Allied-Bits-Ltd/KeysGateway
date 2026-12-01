namespace KeysGateway.Storage;

/// <summary>
/// The capabilities of an <see cref="IMaterialStore"/>.
/// </summary>
/// <param name="ProviderName">A short provider name for diagnostics, for example "aws-secrets-manager".</param>
/// <param name="MaxRecordSize">The largest serialized record the store accepts, in bytes.</param>
/// <param name="MinDeletionWindowDays">The shortest recoverable deletion window, in days (0 if none).</param>
/// <param name="MaxDeletionWindowDays">The longest recoverable deletion window, in days (0 if none).</param>
/// <param name="SupportsPurge">Whether records can be deleted immediately without recovery.</param>
/// <param name="IsDurableReplicated">Whether the store keeps redundant, replicated copies (false for a local database).</param>
public sealed record MaterialStoreCapabilities(
    string ProviderName,
    int MaxRecordSize,
    int MinDeletionWindowDays,
    int MaxDeletionWindowDays,
    bool SupportsPurge,
    bool IsDurableReplicated);
