using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Modify Attribute (KMIP 1.4 §4.15; 2.0 §6.1.32). Changes an existing instance of a client-modifiable attribute.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class ModifyAttributeHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.ModifyAttribute;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipVersion version = context.Version;
        KmipAttributeEntry entry;
        KmipAttributeEntry? current = null;
        if (version.IsV2)
        {
            entry = KmipAttributeRequests.V2(payload, KmipTag.NewAttribute) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NewAttributeMissing.GetValue(c)));
            current = KmipAttributeRequests.V2(payload, KmipTag.CurrentAttribute);
            if (current is not null && !string.Equals(current.Name, entry.Name, StringComparison.Ordinal))
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeNamesDiffer.GetValue(c)));
            }
        }
        else
        {
            entry = KmipAttributeRequests.V1(payload, allowIndex: true);
        }

        int index = entry.Index;
        ManagedObject Change(ManagedObject obj)
        {
            KmipAttributeSet.CheckModifiable(entry.Name, obj, version);
            KmipAttributeSet set = KmipAttributeSet.Load(obj);
            if (current is not null)
            {
                index = set.IndexOf(entry.Name, current.Value);
            }
            else if (version.IsV2 && KmipAttributeSet.IsMultiInstance(entry.Name))
            {
                throw new KmipException(KmipResultReason.MultiValuedAttribute, new LocalizedMessage(c => KmipMessages.MultiInstanceAttributeNeedsCurrent.GetValue(c)));
            }

            set.Replace(entry.Name, index, entry.Value, version);
            return set.Store(obj);
        }

        await service.UpdateAttributesAsync(context.Principal, uid, Change, cancellationToken).ConfigureAwait(false);
        KmipHandlerLog.AttributeChange(context, Operation, uid, entry.Name, index);
        context.IdPlaceholder = uid;
        return version.IsV2
            ? KmipAttributeRequests.Payload(uid)
            : KmipAttributeRequests.Payload(uid, KmipAttributeRequests.Encode(entry.Name, index, entry.Value));
    }
}
