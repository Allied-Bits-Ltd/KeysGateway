using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Translations;
using KeysGateway.Storage;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// The readiness check of one namespace: its metadata store answers, and the KEK can unwrap the
/// namespace root key. A namespace that has no root key yet (nothing stored so far) is ready; the key is created on
/// first use.
/// </summary>
public static class NamespaceHealth
{
    /// <summary>Checks one namespace. Each call unwraps the root key afresh, so it costs one KEK call.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>Whether the namespace can serve requests, and a short description without secrets.</returns>
    public static Task<(bool Ready, string Detail)> CheckAsync(GatewayNamespace ns, CancellationToken cancellationToken)
        => CheckAsync(ns, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, cancellationToken);

    /// <summary>
    /// Checks one namespace and logs the root-key steps (Debug and Trace: load, pin check, unwrap failure). Each call
    /// unwraps the root key afresh, so it costs one KEK call.
    /// </summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>Whether the namespace can serve requests, and a short description without secrets.</returns>
    public static async Task<(bool Ready, string Detail)> CheckAsync(GatewayNamespace ns, Microsoft.Extensions.Logging.ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(logger);
        try
        {
            using NamespaceKeys? keys = await NamespaceKeyring.LoadExistingAsync(ns, logger, cancellationToken).ConfigureAwait(false);
            return (true, keys is null ? CoreMessages.HealthNoRootKeyYet.CurrentValue : CoreMessages.HealthRootKeyUnwrapped.CurrentValue);
        }
        catch (StorageUnavailableException)
        {
            return (false, CoreMessages.HealthMetadataUnavailable.CurrentValue);
        }
        catch (GatewayException ex)
        {
            return (false, ex.Message);
        }
#pragma warning disable CA1031 // A health check must report any failure of the KEK service (each cloud SDK has its own exception types).
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return (false, CoreMessages.HealthKeyProtectorFailed.Filled(ex.GetType().Name));
        }
    }
}
