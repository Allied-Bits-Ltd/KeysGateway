using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;

namespace KeysGateway.TestUtilities;

/// <summary>A logger factory that keeps every formatted log entry, for assertions on log and audit output.</summary>
public sealed class CollectingLoggerFactory : ILoggerFactory
{
    private readonly ConcurrentQueue<LogEntry> entries = new();

    /// <summary>Gets the entries logged so far, in order.</summary>
    public IReadOnlyList<LogEntry> Entries => [.. entries];

    /// <summary>Gets the entries of one category.</summary>
    /// <param name="category">The category.</param>
    /// <returns>The entries.</returns>
    public IReadOnlyList<LogEntry> For(string category) => [.. entries.Where(e => e.Category == category)];

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new Collector(categoryName, entries);

    /// <inheritdoc/>
    public void AddProvider(ILoggerProvider provider)
    {
        // Not needed: entries are collected directly.
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        // Nothing to release.
    }

    /// <summary>One log entry.</summary>
    /// <param name="Category">The category.</param>
    /// <param name="Level">The level.</param>
    /// <param name="EventId">The event identifier.</param>
    /// <param name="Message">The formatted message.</param>
    public sealed record LogEntry(string Category, LogLevel Level, int EventId, string Message);

    private sealed class Collector(string category, ConcurrentQueue<LogEntry> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => entries.Enqueue(new LogEntry(category, logLevel, eventId.Id, formatter(state, exception)));
    }
}
