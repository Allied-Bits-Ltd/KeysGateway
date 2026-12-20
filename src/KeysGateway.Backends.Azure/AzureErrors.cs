using System.Diagnostics;
using System.Text.Json;

using Azure;
using Azure.Identity;

using KeysGateway.Backends.Azure.Translations;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Azure;

/// <summary>
/// Runs Azure SDK calls under the operation deadline and maps SDK failures to gateway exceptions.
/// </summary>
/// <remarks>
/// Mapped exceptions deliberately carry only the operation name, the HTTP status and the service error code. The SDK's
/// own exception messages (which embed response bodies and headers) are never attached, so nothing a service echoes
/// can leak into gateway logs.
/// </remarks>
internal static class AzureErrors
{
    /// <summary>Gets a value indicating whether an HTTP status is worth retrying later (0 is a transport failure).</summary>
    /// <param name="status">The status.</param>
    /// <returns><see langword="true"/> for transient statuses.</returns>
    public static bool IsTransient(int status) => status is 0 or 408 or 429 or >= 500;

    /// <summary>Runs <paramref name="call"/> with <paramref name="timeout"/> as a hard deadline.</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="logger">The logger (operation start and end at Trace, failures at Debug).</param>
    /// <param name="target">The secret name or key identifier, for logs.</param>
    /// <param name="call">The call; it receives the deadline-bound token.</param>
    /// <param name="timeout">The deadline.</param>
    /// <param name="operation">A short operation name for messages.</param>
    /// <param name="cancellationToken">The caller's token. Caller cancellation is rethrown unchanged.</param>
    /// <returns>The call's result.</returns>
    public static async Task<T> RunAsync<T>(
        ILogger logger, string target, Func<CancellationToken, Task<T>> call, TimeSpan timeout, string operation, CancellationToken cancellationToken)
    {
        logger.LogAzureOperationStarted(operation, target, timeout.TotalMilliseconds);
        long start = Stopwatch.GetTimestamp();
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            T result = await call(deadline.Token).ConfigureAwait(false);
            logger.LogAzureOperationCompleted(operation, target, ElapsedMs(start));
            return result;
        }
        catch (Exception ex) when (IsMappable(ex, cancellationToken))
        {
            Exception mapped = Map(ex, operation, cancellationToken);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAzureOperationFailed(operation, target, ElapsedMs(start), Detail(ex), mapped.GetType().Name);
            }

            throw mapped;
        }
    }

    /// <summary>Runs one SDK call and logs its outcome, HTTP status and duration (Debug).</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="logger">The logger.</param>
    /// <param name="api">The SDK call name.</param>
    /// <param name="target">The secret name or key identifier.</param>
    /// <param name="call">The call.</param>
    /// <param name="status">Gets the HTTP status from the result (0 if there is none).</param>
    /// <returns>The call's result.</returns>
    public static async Task<T> CallAsync<T>(ILogger logger, string api, string target, Func<Task<T>> call, Func<T, int> status)
    {
        long start = Stopwatch.GetTimestamp();
        try
        {
            T result = await call().ConfigureAwait(false);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAzureCallSucceeded(api, target, status(result), ElapsedMs(start));
            }

            return result;
        }
        catch (RequestFailedException ex)
        {
            logger.LogAzureCallFailed(api, target, ex.Status, SafeCode(ex.ErrorCode ?? string.Empty), ElapsedMs(start));
            throw;
        }
        catch (Exception ex)
        {
            logger.LogAzureCallError(api, target, ex.GetType().Name, ElapsedMs(start));
            throw;
        }
    }

    /// <summary>Gets the HTTP status of a response, or 0.</summary>
    /// <param name="response">The response.</param>
    /// <returns>The status.</returns>
    public static int StatusOf(Response? response) => response?.Status ?? 0;

    /// <summary>Returns the milliseconds elapsed since a <see cref="Stopwatch"/> timestamp, for logs.</summary>
    /// <param name="start">The start timestamp.</param>
    /// <returns>The elapsed milliseconds, rounded to two decimals.</returns>
    public static double ElapsedMs(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);

    /// <summary>Gets a value indicating whether <see cref="Map"/> handles an exception.</summary>
    /// <param name="exception">The exception.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns><see langword="true"/> if the exception should be mapped.</returns>
    public static bool IsMappable(Exception exception, CancellationToken cancellationToken) => exception switch
    {
        OperationCanceledException => !cancellationToken.IsCancellationRequested,
        RequestFailedException or AuthenticationFailedException or CredentialUnavailableException => true,
        AggregateException or HttpRequestException or IOException or TimeoutException => true,
        _ => false,
    };

    /// <summary>Maps an exception accepted by <see cref="IsMappable"/>.</summary>
    /// <param name="exception">The exception.</param>
    /// <param name="operation">A short operation name.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The mapped exception.</returns>
    public static Exception Map(Exception exception, string operation, CancellationToken cancellationToken) => exception switch
    {
        OperationCanceledException when !cancellationToken.IsCancellationRequested
            => new StorageUnavailableException(AzureMessages.CallTimedOut.Filled(operation)),
        RequestFailedException { Status: 401 or 403 } rfe
            => new StorageUnavailableException(AzureMessages.CallDenied.Filled(operation, rfe.Status)),
        RequestFailedException rfe when IsTransient(rfe.Status)
            => new StorageUnavailableException(AzureMessages.CallUnavailable.Filled(operation, StatusDetail(rfe))),
        RequestFailedException rfe
            => new InvalidOperationException(AzureMessages.CallRejected.Filled(operation, StatusDetail(rfe))),
        AuthenticationFailedException or CredentialUnavailableException
            => new StorageUnavailableException(AzureMessages.AuthenticationFailed.Filled(operation)),
        _ => new StorageUnavailableException(AzureMessages.VaultUnreachable.Filled(operation)),
    };

    /// <summary>
    /// Formats the HTTP status and the service error code for a message. Error codes are short service identifiers,
    /// never data.
    /// </summary>
    /// <param name="exception">The exception.</param>
    /// <returns>The status, with the code if there is one.</returns>
    public static string StatusDetail(RequestFailedException exception)
        => string.IsNullOrEmpty(exception.ErrorCode)
            ? AzureMessages.StatusDetail.Filled(exception.Status)
            : AzureMessages.StatusDetailWithCode.Filled(exception.Status, SafeCode(exception.ErrorCode));

    /// <summary>
    /// Gets the inner error code of a Key Vault error response (<c>error.innererror.code</c>, for example
    /// <c>SecretDisabled</c>), reduced to the identifier alphabet, or <see langword="null"/>. Only that one field is read;
    /// the rest of the body (which may echo the request) is never kept or logged.
    /// </summary>
    /// <param name="exception">The exception.</param>
    /// <returns>The inner error code, or <see langword="null"/>.</returns>
    public static string? InnerErrorCode(RequestFailedException exception)
    {
        const int MaxErrorBody = 16 * 1024;
        try
        {
            if (exception.GetRawResponse() is not { } response)
            {
                return null;
            }

            ReadOnlyMemory<byte> body = response.Content.ToMemory();
            if (body.Length is 0 or > MaxErrorBody)
            {
                return null;
            }

            using JsonDocument document = JsonDocument.Parse(body);
            bool found = document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out JsonElement error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("innererror", out JsonElement inner) && inner.ValueKind == JsonValueKind.Object
                && inner.TryGetProperty("code", out JsonElement code) && code.ValueKind == JsonValueKind.String;
            return found ? SafeCode(document.RootElement.GetProperty("error").GetProperty("innererror").GetProperty("code").GetString() ?? string.Empty) : null;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or NotSupportedException or ObjectDisposedException)
        {
            // No buffered body, or not JSON: no inner code.
            return null;
        }
    }

    private static string Detail(Exception exception) => exception switch
    {
        RequestFailedException rfe => StatusDetail(rfe),
        OperationCanceledException => "timeout",
        _ => exception.GetType().Name,
    };

    private static string SafeCode(string code)
    {
        // Error codes are identifiers such as "Forbidden" or "SecretNotFound"; keep only that alphabet and length.
        Span<char> buffer = stackalloc char[Math.Min(code.Length, 64)];
        int n = 0;
        foreach (char c in code.AsSpan(0, buffer.Length))
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                buffer[n++] = c;
            }
        }

        return new string(buffer[..n]);
    }
}
