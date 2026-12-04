using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP 2.0 Set Attribute (§6.1.49): creates or replaces the value of a single-instance, client-modifiable attribute.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class SetAttributeHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.SetAttribute;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        KmipVersion version = context.Version;
        if (!version.IsV2)
        {
            throw new KmipException(KmipResultReason.OperationNotSupported, new LocalizedMessage(c => KmipMessages.SetAttributeIsKmip2.GetValue(c)));
        }

        string uid = context.ResolveUniqueIdentifier(payload);
        KmipAttributeEntry entry = KmipAttributeRequests.V2(payload, KmipTag.NewAttribute) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NewAttributeMissing.GetValue(c)));
        if (KmipAttributeSet.IsMultiInstance(entry.Name))
        {
            throw new KmipException(KmipResultReason.MultiValuedAttribute, new LocalizedMessage(c => KmipMessages.SetAttributeSingleInstanceOnly.GetValue(c)));
        }

        ManagedObject Change(ManagedObject obj)
        {
            KmipAttributeSet.CheckModifiable(entry.Name, obj, version);
            KmipAttributeSet set = KmipAttributeSet.Load(obj);
            if (set.Get(entry.Name).Count == 0)
            {
                set.Add(entry.Name, entry.Value, version);
            }
            else
            {
                set.Replace(entry.Name, 0, entry.Value, version);
            }

            return set.Store(obj);
        }

        await service.UpdateAttributesAsync(context.Principal, uid, Change, cancellationToken).ConfigureAwait(false);
        KmipHandlerLog.AttributeChange(context, Operation, uid, entry.Name, 0);
        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
