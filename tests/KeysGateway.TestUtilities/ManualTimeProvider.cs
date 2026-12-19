namespace KeysGateway.TestUtilities;

/// <summary>A clock that moves only when told to. Its local time zone is UTC, so the local date does not depend on the machine.</summary>
public sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Creates a clock that starts at 2026-01-01 00:00 UTC.</summary>
    public ManualTimeProvider()
    {
    }

    /// <summary>Creates a clock that starts at the given moment.</summary>
    /// <param name="start">The start time.</param>
    public ManualTimeProvider(DateTimeOffset start) => now = start;

    /// <inheritdoc/>
    public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;

    /// <inheritdoc/>
    public override DateTimeOffset GetUtcNow() => now;

    /// <summary>Moves the clock forward.</summary>
    /// <param name="delta">How far.</param>
    public void Advance(TimeSpan delta) => now += delta;
}
