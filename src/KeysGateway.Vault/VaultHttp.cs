using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Vault.Translations;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Vault;

/// <summary>
/// Reading request bodies and writing Vault responses, shared by the KV and Transit handlers.
/// </summary>
internal static class VaultHttp
{
    private static readonly JsonWriterOptions WriterOptions = new() { Indented = false };

    /// <summary>Writes a JSON response with <c>Content-Type: application/json</c> exactly.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="status">The status code.</param>
    /// <param name="write">Writes the JSON value.</param>
    /// <returns>A task.</returns>
    public static async Task WriteJsonAsync(HttpContext context, int status, Action<Utf8JsonWriter> write)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";
        using ZeroingBufferWriter buffer = new(); // responses may carry secrets; zeroed on dispose
        Utf8JsonWriter writer = new(buffer, WriterOptions);
        await using (writer.ConfigureAwait(false))
        {
            write(writer);
        }

        await context.Response.Body.WriteAsync(buffer.WrittenMemory, context.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>Writes a Vault error response: <c>{"errors":[message]}</c>, or an empty list for an empty message.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="status">The status code.</param>
    /// <param name="message">The error text.</param>
    /// <returns>A task.</returns>
    public static Task ErrorAsync(HttpContext context, int status, string message)
        => WriteJsonAsync(context, status, w =>
        {
            w.WriteStartObject();
            w.WriteStartArray("errors");
            if (message.Length > 0)
            {
                w.WriteStringValue(message);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        });

    /// <summary>Writes an error unless the response has already started (then the connection is aborted instead).</summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="status">The status code.</param>
    /// <param name="message">The error text.</param>
    /// <returns>A task.</returns>
    public static Task TryErrorAsync(HttpContext context, int status, string message)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return Task.CompletedTask;
        }

        return ErrorAsync(context, status, message);
    }

    /// <summary>Writes the Vault response envelope around <paramref name="data"/>.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="status">The status code.</param>
    /// <param name="data">Writes the <c>data</c> value, or <see langword="null"/> for <c>null</c>.</param>
    /// <param name="mountType">The reported <c>mount_type</c>, or <see langword="null"/> to leave it out.</param>
    /// <returns>A task.</returns>
    public static Task EnvelopeAsync(HttpContext context, int status, Action<Utf8JsonWriter>? data, string? mountType = "kv")
        => WriteJsonAsync(context, status, w =>
        {
            w.WriteStartObject();
            w.WriteString("request_id", Guid.NewGuid().ToString());
            w.WriteString("lease_id", string.Empty);
            w.WriteBoolean("renewable", false);
            w.WriteNumber("lease_duration", 0);
            w.WritePropertyName("data");
            if (data is null)
            {
                w.WriteNullValue();
            }
            else
            {
                data(w);
            }

            w.WriteNull("wrap_info");
            w.WriteNull("warnings");
            w.WriteNull("auth");
            if (mountType is not null)
            {
                w.WriteString("mount_type", mountType);
            }

            w.WriteEndObject();
        });

    /// <summary>
    /// Reads the request body as JSON, whatever its content type, into a buffer that is zeroed as it grows and when done.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="max">The maximum body size in bytes; a larger body fails with 413.</param>
    /// <param name="logger">Logs the body shape (field names only) at Trace.</param>
    /// <returns>The parsed body, or <see langword="null"/> when it is empty.</returns>
    public static async Task<JsonNode?> ReadBodyAsync(HttpContext context, int max, ILogger logger)
    {
        if (context.Request.ContentLength > max)
        {
            throw new BadHttpRequestException(VaultMessages.BodyExceedsLimit.CurrentValue, StatusCodes.Status413PayloadTooLarge);
        }

        // The body carries secret values: read straight into a buffer that is zeroed as it grows and when done.
        using ZeroingBufferWriter buffer = new((int)Math.Min(context.Request.ContentLength ?? 4096, max) + 1);
        int read;
        while ((read = await context.Request.Body.ReadAsync(buffer.GetMemory(16 * 1024), context.RequestAborted).ConfigureAwait(false)) > 0)
        {
            buffer.Advance(read);
            if (buffer.WrittenCount > max)
            {
                throw new BadHttpRequestException(VaultMessages.BodyExceedsLimit.CurrentValue, StatusCodes.Status413PayloadTooLarge);
            }
        }

        JsonNode? body = buffer.WrittenCount == 0 ? null : JsonNode.Parse(buffer.WrittenMemory.Span, documentOptions: new JsonDocumentOptions { MaxDepth = 32 });
        if (logger.IsEnabled(LogLevel.Trace))
        {
            // Field names only; of data (the secret), only the number of fields.
            JsonObject? fields = body as JsonObject;
            int dataFields = -1;
            try
            {
                dataFields = fields?["data"] is JsonObject data ? data.Count : -1;
            }
            catch (ArgumentException)
            {
                // A duplicated key in data: counting must not change the answer (it is accepted, with the last value).
            }

            logger.LogVaultBody(
                buffer.WrittenCount,
                fields is null ? string.Empty : string.Join(", ", fields.Select(p => p.Key)),
                dataFields);
        }

        return body;
    }
}
