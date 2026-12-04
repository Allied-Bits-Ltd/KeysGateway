namespace KeysGateway.Server.Logging;

/// <summary>One log event to send.</summary>
/// <param name="Time">When it was logged.</param>
/// <param name="Level">The level.</param>
/// <param name="Category">The logger category.</param>
/// <param name="EventId">The event ID.</param>
/// <param name="Text">The formatted message, with the exception if there is one.</param>
internal readonly record struct SyslogEntry(DateTimeOffset Time, LogLevel Level, string Category, EventId EventId, string Text);
