using KeysGateway.Server.Logging;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

public sealed class DeferredLoggerFactoryTests
{
    [Fact]
    public void Events_before_attach_are_replayed_in_order_and_later_ones_forwarded()
    {
        using DeferredLoggerFactory deferred = new();
        ILogger early = deferred.CreateLogger("Early");
        Assert.True(early.IsEnabled(LogLevel.Trace));
        early.Log(LogLevel.Debug, new EventId(1), "one", null, (s, _) => s);
        early.Log(LogLevel.Trace, new EventId(2), "two", null, (s, _) => s);

        using CollectingLoggerFactory target = new();
        deferred.Attach(target);
        early.Log(LogLevel.Information, new EventId(3), "three", null, (s, _) => s);
        deferred.CreateLogger("Late").Log(LogLevel.Warning, new EventId(4), "four", null, (s, _) => s);

        Assert.Equal(["Early:1:one", "Early:2:two", "Early:3:three", "Late:4:four"], target.Entries.Select(e => $"{e.Category}:{e.EventId}:{e.Message}"));
    }

    [Fact]
    public void Events_beyond_the_capacity_are_counted_and_reported()
    {
        using DeferredLoggerFactory deferred = new();
        ILogger logger = deferred.CreateLogger("Busy");
        for (int i = 0; i < DeferredLoggerFactory.Capacity + 5; i++)
        {
            logger.Log(LogLevel.Trace, default, "x", null, (s, _) => s);
        }

        using CollectingLoggerFactory target = new();
        deferred.Attach(target);

        Assert.Equal(DeferredLoggerFactory.Capacity + 1, target.Entries.Count);
        Assert.Equal(5304, target.Entries[^1].EventId);
        Assert.Contains("5", target.Entries[^1].Message, StringComparison.Ordinal);
    }
}
