using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;

namespace KeysGateway.TestUtilities;

/// <summary>A logger factory that keeps every formatted log entry, for assertions on log and audit output.</summary>
public sealed class CollectingLoggerFactory : ILoggerFactory
{
    private readonly ConcurrentQueue<LogEntry> entries = new();

    /// <summary>Gets the entries logged so far, in order.</summary>
#pragma warning disable S2365 // A snapshot is intended: loggers keep writing while tests read; used in hundreds of asserts.
    public IReadOnlyList<LogEntry> Entries => [.. entries];
#pragma warning restore S2365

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
    /// <param name="Exception">
    /// The text of the exception passed to the logger (<see cref="Exception.ToString"/>, inner exceptions included), or
    /// <see langword="null"/>. The gateway's log outputs write this text, so secret-absence assertions must cover it.
    /// </param>
    public sealed record LogEntry(string Category, LogLevel Level, int EventId, string Message, string? Exception = null)
    {
        /// <summary>Gets everything a log output could write for this entry: the message and the exception text.</summary>
        public string Text => Exception is null ? Message : Message + Environment.NewLine + Exception;
    }

    private sealed class Collector(string category, ConcurrentQueue<LogEntry> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => entries.Enqueue(new LogEntry(category, logLevel, eventId.Id, formatter(state, exception), exception?.ToString()));
    }
}
