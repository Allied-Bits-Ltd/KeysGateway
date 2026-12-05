using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Get Attribute List (KMIP 1.4 §4.13; 2.0 §6.1.22).
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class GetAttributeListHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.GetAttributeList;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipHandlerLog.ObjectOperation(context, Operation, uid);
        ManagedObject obj = await service.GetMetadataAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        List<TtlvItem> children = [TtlvItem.TextString(KmipTag.UniqueIdentifier, uid)];
        foreach (string name in KmipAttributes.FromObject(obj).Select(a => a.Name).Distinct(StringComparer.Ordinal))
        {
            children.Add(context.Version.IsV2 ? KmipAttributes.Reference(name) : TtlvItem.TextString(KmipTag.AttributeName, name));
        }

        context.IdPlaceholder = uid;
        return TtlvItem.Structure(KmipTag.ResponsePayload, children);
    }
}
