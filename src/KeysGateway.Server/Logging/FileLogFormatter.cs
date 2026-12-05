// fixed-text file: log file syntax (level codes and JSON property names), not messages
using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Formats log file lines. Text: <c>2026-03-04T05:06:07.123Z info KeysGateway.Audit[9001] message</c>, with every
/// further line of a message or exception indented, so that no logged text can start a line that looks like an
/// event. JSON: one object per line with <c>time</c>, <c>level</c>, <c>category</c>, <c>eventId</c>,
/// <c>eventName</c>, <c>message</c> and <c>exception</c>.
/// </summary>
internal static class FileLogFormatter
{
    private const string Indent = "    ";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    /// <summary>Formats an entry as one or more lines of text, ending with a line break.</summary>
    /// <param name="entry">The entry.</param>
    /// <returns>The UTF-8 bytes.</returns>
    public static byte[] FormatText(FileLogEntry entry)
    {
        StringBuilder text = new(entry.Message.Length + 96);
        text.Append(entry.Time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture))
            .Append(' ').Append(LevelCode(entry.Level))
            .Append(' ').Append(entry.Category)
            .Append('[').Append(entry.EventId.Id.ToString(CultureInfo.InvariantCulture)).Append("] ");
        AppendIndented(text, entry.Message);
        if (entry.Exception is not null)
        {
            text.Append('\n').Append(Indent);
            AppendIndented(text, entry.Exception);
        }

        text.Append('\n');
        return Utf8.GetBytes(text.ToString());
    }

    /// <summary>Formats an entry as one JSON object on one line, ending with a line break.</summary>
    /// <param name="entry">The entry.</param>
    /// <returns>The UTF-8 bytes.</returns>
    public static byte[] FormatJson(FileLogEntry entry)
    {
        ArrayBufferWriter<byte> buffer = new(entry.Message.Length + 160);
        using (Utf8JsonWriter json = new(buffer))
        {
            json.WriteStartObject();
            json.WriteString("time", entry.Time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture));
            json.WriteString("level", entry.Level.ToString());
            json.WriteString("category", entry.Category);
            json.WriteNumber("eventId", entry.EventId.Id);
            if (!string.IsNullOrEmpty(entry.EventId.Name))
            {
                json.WriteString("eventName", entry.EventId.Name);
            }

            json.WriteString("message", entry.Message);
            if (entry.Exception is not null)
            {
                json.WriteString("exception", entry.Exception);
            }

            json.WriteEndObject();
        }

        byte[] line = new byte[buffer.WrittenCount + 1];
        buffer.WrittenSpan.CopyTo(line);
        line[^1] = (byte)'\n';
        return line;
    }

    /// <summary>Gets the four-letter level code of the text format (as the console uses).</summary>
    /// <param name="level">The level.</param>
    /// <returns>The code.</returns>
    internal static string LevelCode(LogLevel level) => level switch
    {
        LogLevel.Trace => "trce",
        LogLevel.Debug => "dbug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "fail",
        LogLevel.Critical => "crit",
        _ => "none",
    };

    private static void AppendIndented(StringBuilder text, string value)
    {
        int start = 0;
        while (true)
        {
            int end = value.IndexOfAny(['\r', '\n'], start);
            if (end < 0)
            {
                text.Append(value, start, value.Length - start);
                return;
            }

            text.Append(value, start, end - start).Append('\n').Append(Indent);
            start = end + (value[end] == '\r' && end + 1 < value.Length && value[end + 1] == '\n' ? 2 : 1);
        }
    }
}
