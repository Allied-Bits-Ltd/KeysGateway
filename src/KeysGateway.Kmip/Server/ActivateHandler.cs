using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Activate (KMIP 1.4 §4.19; 2.0 §6.1.2): Pre-Active → Active.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class ActivateHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Activate;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipHandlerLog.ObjectOperation(context, Operation, uid);
        await service.ActivateAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
