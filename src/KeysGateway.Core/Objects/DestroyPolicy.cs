namespace KeysGateway.Core.Objects;

/// <summary>
/// How the material of a destroyed object is deleted. Destroy itself is immediate: material access
/// is refused at once on every instance. The policy only governs when the backend copy is deleted.
/// </summary>
/// <param name="Mode">The mode.</param>
/// <param name="Days">For <see cref="DestroyMode.Grace"/>: the days the gateway waits before requesting backend deletion.</param>
/// <param name="BackendRecoveryDays">
/// The recovery window requested from the backend for <see cref="DestroyMode.Grace"/> and <see cref="DestroyMode.Immediate"/>
/// (clamped by each backend to its own range). Ignored for <see cref="DestroyMode.Purge"/>.
/// </param>
public sealed record DestroyPolicy(DestroyMode Mode, int Days, int BackendRecoveryDays = 7)
{
    /// <summary>Gets the policy that requests deletion with a recovery window at once.</summary>
    public static DestroyPolicy Immediate => new(DestroyMode.Immediate, 0);

    /// <summary>Gets the policy that force-deletes the material at once, without backend recovery.</summary>
    public static DestroyPolicy Purge => new(DestroyMode.Purge, 0, 0);

    /// <summary>Creates a grace policy.</summary>
    /// <param name="days">The days the gateway waits before requesting deletion.</param>
    /// <returns>The policy.</returns>
    public static DestroyPolicy Grace(int days)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(days);
        return new(DestroyMode.Grace, days);
    }
}
