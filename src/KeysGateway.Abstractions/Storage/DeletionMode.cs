namespace KeysGateway.Storage;

/// <summary>
/// How a material record is deleted.
/// </summary>
/// <param name="Kind">The deletion kind.</param>
/// <param name="WindowDays">The recovery window in days, for <see cref="DeletionKind.Window"/>.</param>
public readonly record struct DeletionMode(DeletionKind Kind, int WindowDays)
{
    /// <summary>Deletion after a recoverable window.</summary>
    /// <param name="days">The window in days.</param>
    /// <returns>The mode.</returns>
    public static DeletionMode Window(int days)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(days);
        return new(DeletionKind.Window, days);
    }

    /// <summary>Gets immediate deletion without recovery.</summary>
    public static DeletionMode Purge => new(DeletionKind.Purge, 0);
}
