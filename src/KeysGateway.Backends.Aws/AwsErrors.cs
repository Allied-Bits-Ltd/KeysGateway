using System.Diagnostics;
using System.Net;

using Amazon.Runtime;

using KeysGateway.Backends.Aws.Translations;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Aws;

/// <summary>
/// Classifies AWS SDK failures and bounds calls by a deadline. Messages produced here never contain secrets: they use
/// only the service name, the operation name and the AWS error code.
/// </summary>
internal static class AwsErrors
{
    /// <summary>Runs a call under a deadline linked to the caller's token.</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="service">The service name for messages.</param>
    /// <param name="operation">The operation name for messages.</param>
    /// <param name="timeout">The deadline.</param>
    /// <param name="call">The call.</param>
    /// <param name="cancellationToken">The caller's token. Its cancellation propagates as <see cref="OperationCanceledException"/>.</param>
    /// <returns>The result.</returns>
    /// <exception cref="StorageUnavailableException">The deadline (or the SDK's own HTTP timeout) expired.</exception>
    public static async Task<T> WithDeadlineAsync<T>(
        string service, string operation, TimeSpan timeout, Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            return await call(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // No inner exception: SDK exceptions can carry request and response text, and log outputs write inner
            // exceptions.
#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
            throw new StorageUnavailableException(AwsMessages.CallTimedOut.Filled(service, operation));
#pragma warning restore MA0054
        }
    }

    /// <summary>Gets a value indicating whether the failure is an authorization or credential problem.</summary>
    /// <param name="ex">The service exception.</param>
    /// <returns><see langword="true"/> for access denied and invalid or expired credentials.</returns>
    public static bool IsAccessDenied(AmazonServiceException ex)
        => ex.StatusCode == HttpStatusCode.Forbidden
        || ex.ErrorCode is "AccessDeniedException" or "AccessDenied" or "UnrecognizedClientException" or "InvalidClientTokenId"
            or "ExpiredTokenException" or "ExpiredToken" or "InvalidSignatureException" or "IncompleteSignature" or "MissingAuthenticationToken";

    /// <summary>Gets a value indicating whether the failure is throttling.</summary>
    /// <param name="ex">The service exception.</param>
    /// <returns><see langword="true"/> for throttling.</returns>
    public static bool IsThrottling(AmazonServiceException ex)
        => ex.StatusCode == HttpStatusCode.TooManyRequests
        || ex.ErrorCode is "ThrottlingException" or "Throttling" or "TooManyRequestsException" or "RequestLimitExceeded"
            or "LimitExceededException" or "ProvisionedThroughputExceededException";

    /// <summary>Gets a value indicating whether the failure is a service-side (5xx) error.</summary>
    /// <param name="ex">The service exception.</param>
    /// <returns><see langword="true"/> for server errors.</returns>
    public static bool IsServerError(AmazonServiceException ex)
        => (int)ex.StatusCode >= 500 || ex.ErrorType == ErrorType.Receiver;

    /// <summary>Gets a value indicating whether the failure happened below the service (network, DNS, TLS, credentials lookup).</summary>
    /// <param name="ex">The exception.</param>
    /// <returns><see langword="true"/> for transport failures.</returns>
    public static bool IsTransport(Exception ex)
        => ex is HttpRequestException or IOException or TimeoutException
        || (ex is AmazonClientException && ex is not AmazonServiceException);

    /// <summary>Describes a service exception in a safe, generic way.</summary>
    /// <param name="service">The service name.</param>
    /// <param name="operation">The operation name.</param>
    /// <param name="ex">The service exception.</param>
    /// <returns>A message without secrets.</returns>
    public static string Describe(string service, string operation, AmazonServiceException ex)
    {
        if (IsAccessDenied(ex))
        {
            return AwsMessages.RequestDenied.Filled(service, operation);
        }

        if (IsThrottling(ex))
        {
            return AwsMessages.RequestThrottled.Filled(service, operation);
        }

        if (IsServerError(ex))
        {
            return AwsMessages.RequestServiceError.Filled(service, operation);
        }

        return AwsMessages.RequestRejected.Filled(service, operation, SafeCode(ex));
    }

    /// <summary>Returns the AWS error code if it looks like a plain identifier, otherwise a placeholder.</summary>
    /// <param name="ex">The service exception.</param>
    /// <returns>The code.</returns>
    public static string SafeCode(AmazonServiceException ex)
    {
        string? code = ex.ErrorCode;
        if (string.IsNullOrEmpty(code) || code.Length > 64 || !code.All(char.IsAsciiLetterOrDigit))
        {
            return ex.GetType().Name;
        }

        return code;
    }

    /// <summary>
    /// Creates the gateway's exception for a service failure. The SDK exception is never attached as an inner exception
    /// (its message can contain the raw response); what callers need from it is recorded in
    /// <see cref="Exception.Data"/>, which log outputs do not write: <see cref="ErrorCodeKey"/> (the safe error code)
    /// and <see cref="AccessDeniedKey"/>.
    /// </summary>
    /// <param name="message">The safe message.</param>
    /// <param name="ex">The service exception.</param>
    /// <returns>The exception to throw.</returns>
    public static StorageUnavailableException Unavailable(string message, AmazonServiceException ex)
    {
        StorageUnavailableException mapped = new(message);
        mapped.Data[ErrorCodeKey] = SafeCode(ex);
        // Only a refusal of a valid identity: invalid or expired credentials are an outage of the credential source,
        // reported as Degraded (a start-up with expired credentials is not refused).
        mapped.Data[AccessDeniedKey] = ex.StatusCode == HttpStatusCode.Forbidden || ex.ErrorCode is "AccessDeniedException" or "AccessDenied";
        return mapped;
    }

    /// <summary>Gets a value indicating whether a mapped exception came from an access-denied service error.</summary>
    /// <param name="ex">The mapped exception.</param>
    /// <returns><see langword="true"/> for access denied and invalid or expired credentials.</returns>
    public static bool WasAccessDenied(Exception ex) => ex.Data[AccessDeniedKey] is true;

    /// <summary>Gets the safe AWS error code recorded on a mapped exception.</summary>
    /// <param name="ex">The mapped exception.</param>
    /// <returns>The code, or <see langword="null"/>.</returns>
    public static string? ErrorCodeOf(Exception ex) => ex.Data[ErrorCodeKey] as string;

    /// <summary>The <see cref="Exception.Data"/> key of the safe AWS error code.</summary>
    public const string ErrorCodeKey = "KeysGateway.Aws.ErrorCode"; // fixed text: dictionary key

    /// <summary>The <see cref="Exception.Data"/> key of the access-denied flag.</summary>
    public const string AccessDeniedKey = "KeysGateway.Aws.AccessDenied"; // fixed text: dictionary key

    /// <summary>Returns the milliseconds elapsed since a <see cref="Stopwatch"/> timestamp, for logs.</summary>
    /// <param name="start">The start timestamp.</param>
    /// <returns>The elapsed milliseconds, rounded to two decimals.</returns>
    public static double ElapsedMs(long start) => Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2);

    /// <summary>Logs a successful call (Debug).</summary>
    /// <param name="logger">The logger.</param>
    /// <param name="service">The service name.</param>
    /// <param name="operation">The API operation.</param>
    /// <param name="target">The secret name or key identifier.</param>
    /// <param name="start">The start timestamp.</param>
    /// <param name="response">The response, or <see langword="null"/>.</param>
    public static void LogSucceeded(ILogger logger, string service, string operation, string target, long start, object? response)
    {
        if (!logger.IsEnabled(LogLevel.Debug))
        {
            return;
        }

        AmazonWebServiceResponse? web = response as AmazonWebServiceResponse;
        logger.LogAwsCallSucceeded(service, operation, target, web is null ? 0 : (int)web.HttpStatusCode, ElapsedMs(start), web?.ResponseMetadata?.RequestId ?? string.Empty);
    }

    /// <summary>Logs a call that failed with a service error (Debug).</summary>
    /// <param name="logger">The logger.</param>
    /// <param name="service">The service name.</param>
    /// <param name="operation">The API operation.</param>
    /// <param name="target">The secret name or key identifier.</param>
    /// <param name="start">The start timestamp.</param>
    /// <param name="ex">The service exception.</param>
    /// <param name="handling">What the gateway makes of it (an exception type name).</param>
    public static void LogFailed(ILogger logger, string service, string operation, string target, long start, AmazonServiceException ex, string handling)
        => logger.LogAwsCallFailed(service, operation, target, SafeCode(ex), (int)ex.StatusCode, ElapsedMs(start), ex.RequestId ?? string.Empty, handling);

    /// <summary>Converts an SDK timestamp to UTC.</summary>
    /// <param name="value">The timestamp.</param>
    /// <returns>The UTC timestamp, or <see langword="null"/>.</returns>
    public static DateTimeOffset? ToUtc(DateTime? value)
    {
        if (value is not { } d)
        {
            return null;
        }

        DateTime utc = d.Kind switch
        {
            DateTimeKind.Unspecified => DateTime.SpecifyKind(d, DateTimeKind.Utc),
            _ => d.ToUniversalTime(),
        };
        return new DateTimeOffset(utc, TimeSpan.Zero);
    }
}
