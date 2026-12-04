namespace KeysGateway.Server.Logging;

/// <summary>One log event to write to the log file.</summary>
/// <param name="Time">When it was logged (UTC).</param>
/// <param name="Level">The level.</param>
/// <param name="Category">The logger category.</param>
/// <param name="EventId">The event ID.</param>
/// <param name="Message">The formatted message.</param>
/// <param name="Exception">The exception text, or <see langword="null"/>.</param>
internal readonly record struct FileLogEntry(DateTimeOffset Time, LogLevel Level, string Category, EventId EventId, string Message, string? Exception);
