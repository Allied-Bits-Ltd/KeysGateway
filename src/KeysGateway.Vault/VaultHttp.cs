using System.Text.Json;

using KeysGateway.Vault.Translations;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Vault;

/// <summary>
/// Reading request bodies and writing Vault responses, shared by the KV and Transit handlers.
/// </summary>
internal static class VaultHttp
{
    // The body buffer's first size at most; it grows with the bytes actually received.
    private const int InitialBodyBuffer = 4096;

    // The least free space the body buffer offers to each read; it doubles when less is left.
    private const int BodyReadChunk = 1024;

    internal static readonly JsonWriterOptions WriterOptions = new() { Indented = false };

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

    /// <summary>The first size of the body buffer: small, whatever <c>Content-Length</c> claims.</summary>
    /// <param name="contentLength">The declared body length, if any.</param>
    /// <param name="max">The maximum body size in bytes.</param>
    /// <returns>The capacity.</returns>
    internal static int InitialBodyCapacity(long? contentLength, int max) => (int)Math.Min(Math.Min(contentLength ?? InitialBodyBuffer, InitialBodyBuffer), max) + 1;

    /// <summary>
    /// Reads the request body into a buffer that is zeroed as it grows and when disposed. It starts small and grows with
    /// the bytes actually received: sizing it from <c>Content-Length</c> would let a client pin up to the maximum body
    /// size per request without sending a byte.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="max">The maximum body size in bytes; a larger body fails with 413.</param>
    /// <returns>The buffer; the caller disposes it.</returns>
    public static async Task<ZeroingBufferWriter> ReadBufferAsync(HttpContext context, int max)
    {
        if (context.Request.ContentLength > max)
        {
            throw new BadHttpRequestException(VaultMessages.BodyExceedsLimit.CurrentValue, StatusCodes.Status413PayloadTooLarge);
        }

        ZeroingBufferWriter buffer = new(InitialBodyCapacity(context.Request.ContentLength, max));
        try
        {
            int read;
            while ((read = await context.Request.Body.ReadAsync(buffer.GetMemory(BodyReadChunk), context.RequestAborted).ConfigureAwait(false)) > 0)
            {
                buffer.Advance(read);
                if (buffer.WrittenCount > max)
                {
                    throw new BadHttpRequestException(VaultMessages.BodyExceedsLimit.CurrentValue, StatusCodes.Status413PayloadTooLarge);
                }
            }

            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Reads the request body as JSON, whatever its content type, into a buffer that is zeroed as it grows and when the
    /// body is disposed. The document reads the buffer in place: a <c>JsonNode</c> would copy every value, plaintext
    /// included, into strings that cannot be zeroed.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="max">The maximum body size in bytes; a larger body fails with 413.</param>
    /// <param name="logger">Logs the body shape (field names only) at Trace.</param>
    /// <returns>The body; the caller disposes it when the request is done.</returns>
    public static async Task<JsonBody> ReadJsonBodyAsync(HttpContext context, int max, ILogger logger)
    {
        ZeroingBufferWriter? buffer = await ReadBufferAsync(context, max).ConfigureAwait(false);
        JsonBody? body = null;
        try
        {
            int length = buffer.WrittenCount;
            body = new JsonBody(buffer, length == 0 ? null : JsonDocument.Parse(buffer.WrittenMemory, new JsonDocumentOptions { MaxDepth = 32 }));
            buffer = null; // the body owns it now
            if (logger.IsEnabled(LogLevel.Trace))
            {
                // Field names only; of data (the secret), only the number of fields.
                JsonElement? fields = body.Root is { ValueKind: JsonValueKind.Object } root ? root : null;
                logger.LogVaultBody(
                    length,
                    fields is { } f ? string.Join(", ", f.EnumerateObject().Select(p => p.Name)) : string.Empty,
                    fields is { } o && o.TryGetProperty("data", out JsonElement data) && data.ValueKind == JsonValueKind.Object ? data.EnumerateObject().Count() : -1);
            }

            JsonBody result = body;
            body = null;
            return result;
        }
        finally
        {
            body?.Dispose();
            buffer?.Dispose();
        }
    }

    /// <summary>
    /// Sets the audit outcome and detail of the request, for a handler whose status code does not say what happened
    /// (a status the client chose).
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="outcome">The outcome, one of <see cref="KeysGateway.Core.Diagnostics.RequestOutcome"/>.</param>
    /// <param name="detail">The audit detail.</param>
    public static void SetOutcome(HttpContext context, string outcome, string detail)
        => context.Features.Set(new HandlerOutcome(outcome, detail));

    /// <summary>An audit outcome set by a handler.</summary>
    /// <param name="Outcome">The outcome.</param>
    /// <param name="Detail">The audit detail.</param>
    internal sealed record HandlerOutcome(string Outcome, string Detail);

    /// <summary>A request body: the zeroed buffer it was read into and the document that reads it in place.</summary>
    /// <param name="buffer">The buffer.</param>
    /// <param name="document">The document, or <see langword="null"/> for an empty body.</param>
    internal sealed class JsonBody(ZeroingBufferWriter buffer, JsonDocument? document) : IDisposable
    {
        /// <summary>Gets the root value, or <see langword="null"/> for an empty body.</summary>
        public JsonElement? Root => document?.RootElement;

        /// <summary>Releases the document and zeroes the buffer.</summary>
        public void Dispose()
        {
            document?.Dispose();
            buffer.Dispose();
        }
    }
}
