using Azure;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>Fault injection shared by the fake SDK clients.</summary>
internal sealed class FakeFaults
{
    /// <summary>Gets or sets an HTTP status every call fails with (for example 429 or 503).</summary>
    public int? FailWithStatus { get; set; }

    /// <summary>Gets or sets an exception every call fails with (for example an error response with a JSON body).</summary>
    public Func<Exception>? FailWith { get; set; }

    /// <summary>Gets or sets a value indicating whether every call hangs until cancelled.</summary>
    public bool Hang { get; set; }

    public async Task GateAsync(CancellationToken cancellationToken)
    {
        if (Hang)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        if (FailWith is { } fail)
        {
            throw fail();
        }

        if (FailWithStatus is { } status)
        {
            throw new RequestFailedException(status, "Simulated service failure.", status == 429 ? "Throttled" : "Simulated", null);
        }
    }
}
