using KeysGateway.Server.Logging;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The level floor that keeps Kestrel's bad-request details out of every log output.</summary>
public sealed class CategoryLevelFloorTests
{
    private const string Category = "Microsoft.AspNetCore.Server.Kestrel.BadRequests";

    [Theory]
    [InlineData("Logging:File:LogLevel:Default", "Trace")]
    [InlineData("Logging:File:LogLevel:Microsoft.AspNetCore.Server.Kestrel", "Debug")]
    [InlineData("Logging:File:LogLevel:" + Category, "Debug")]
    [InlineData("Logging:LogLevel:Default", "Trace")]
    [InlineData("Logging:LogLevel:" + Category, "Trace")]
    public void A_configured_level_does_not_bring_the_category_below_information(string setting, string level)
    {
        // A level of the file output's own (Logging:File:LogLevel:Default) overrode the general
        // filter, and Kestrel's Debug events, which can hold part of a request header, reached the file.
        using RecordingProvider file = new();
        using ServiceProvider services = Build(setting, level, file, floor: true);
        ILogger logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(Category);
        logger.LogDebug("debug event");
        logger.LogInformation("information event");
        Assert.Equal(["information event"], file.Messages);
    }

    [Fact]
    public void Without_the_floor_the_output_level_lets_the_category_through()
    {
        // The setup of the tests above reaches the problem they guard against.
        using RecordingProvider file = new();
        using ServiceProvider services = Build("Logging:File:LogLevel:Default", "Trace", file, floor: false);
        services.GetRequiredService<ILoggerFactory>().CreateLogger(Category).LogDebug("debug event");
        Assert.Equal(["debug event"], file.Messages);
    }

    [Fact]
    public void A_stricter_configured_level_is_kept_and_other_categories_are_not_touched()
    {
        using RecordingProvider file = new();
        Dictionary<string, string?> settings = new()
        {
            ["Logging:File:LogLevel:" + Category] = "Warning",
            ["Logging:File:LogLevel:Default"] = "Trace",
        };
        using ServiceProvider services = Build(settings, file, floor: true);
        ILoggerFactory factory = services.GetRequiredService<ILoggerFactory>();
        factory.CreateLogger(Category).LogInformation("information event");
        factory.CreateLogger(Category).LogWarning("warning event");
        factory.CreateLogger("KeysGateway.Other").LogTrace("trace event");
        Assert.Equal(["warning event", "trace event"], file.Messages);
    }

    private static ServiceProvider Build(string setting, string level, RecordingProvider provider, bool floor)
        => Build(new Dictionary<string, string?> { [setting] = level }, provider, floor);

    private static ServiceProvider Build(Dictionary<string, string?> settings, RecordingProvider provider, bool floor)
    {
        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        ServiceCollection services = new();
        services.AddLogging(logging =>
        {
            logging.AddConfiguration(configuration.GetSection("Logging"));
            logging.AddProvider(provider);
            if (floor)
            {
                logging.AddLevelFloor(Category, LogLevel.Information);
            }
        });
        return services.BuildServiceProvider();
    }

    // Stands in for the log file output: the same alias, so the same Logging:File settings apply.
    [ProviderAlias("File")]
    private sealed class RecordingProvider : ILoggerProvider
    {
        private readonly List<string> messages = [];

        public IReadOnlyList<string> Messages
        {
            get
            {
                lock (messages)
                {
                    return [.. messages];
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => new Recorder(messages);

        public void Dispose()
        {
            // Nothing to release.
        }

        private sealed class Recorder(List<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                lock (messages)
                {
                    messages.Add(formatter(state, exception));
                }
            }
        }
    }
}
