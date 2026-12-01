using System.Net;

using Amazon.Runtime;

using KeysGateway.Storage;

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
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new StorageUnavailableException($"The {service} {operation} call did not complete within the operation timeout.", ex);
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
            return $"{service} denied the {operation} request (access denied or invalid credentials). Check the gateway's IAM permissions and credentials.";
        }

        if (IsThrottling(ex))
        {
            return $"{service} throttled the {operation} request.";
        }

        if (IsServerError(ex))
        {
            return $"{service} failed the {operation} request with a service error.";
        }

        return $"{service} rejected the {operation} request ({SafeCode(ex)}).";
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
