namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A fixed, manually advanced clock.</summary>
internal sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset now = start;

    public override DateTimeOffset GetUtcNow() => now;

    public void Advance(TimeSpan by) => now += by;
}
