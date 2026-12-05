using KeysGateway.Core;
using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Destroy (KMIP 1.4 §4.21; 2.0 §6.1.15). Allowed only with the Destroy permission in a namespace that allows
/// destruction, and only for Pre-Active, Deactivated and Compromised objects. Material access ends at
/// once; backend deletion follows the namespace's destroy policy.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class DestroyHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Destroy;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipHandlerLog.ObjectOperation(context, Operation, uid);
        try
        {
            await service.DestroyAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        }
        catch (GatewayException ex) when (ex.Error == GatewayError.WrongState)
        {
            // The OASIS SKLC test cases (1.4 and 2.0) expect Permission Denied for destroying an Active key.
            context.Logger.LogDestroyWrongState(uid);
            throw ex.LocalizedMessage is { } text ? new KmipException(KmipResultReason.PermissionDenied, text) : new KmipException(KmipResultReason.PermissionDenied, ex.Message);
        }

        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
