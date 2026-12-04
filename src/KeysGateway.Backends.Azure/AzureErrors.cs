using Azure;
using Azure.Identity;

using KeysGateway.Backends.Azure.Translations;
using KeysGateway.Storage;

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
    /// <param name="call">The call; it receives the deadline-bound token.</param>
    /// <param name="timeout">The deadline.</param>
    /// <param name="operation">A short operation name for messages.</param>
    /// <param name="cancellationToken">The caller's token. Caller cancellation is rethrown unchanged.</param>
    /// <returns>The call's result.</returns>
    public static async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> call, TimeSpan timeout, string operation, CancellationToken cancellationToken)
    {
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            return await call(deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsMappable(ex, cancellationToken))
        {
            throw Map(ex, operation, cancellationToken);
        }
    }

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
