using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
            entry = KmipAttributeRequests.V2(payload, KmipTag.NewAttribute) ?? throw KmipException.InvalidField("The New Attribute is missing.");
            current = KmipAttributeRequests.V2(payload, KmipTag.CurrentAttribute);
            if (current is not null && !string.Equals(current.Name, entry.Name, StringComparison.Ordinal))
            {
                throw KmipException.InvalidField("The Current Attribute and the New Attribute differ in name.");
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
                throw new KmipException(KmipResultReason.MultiValuedAttribute, "The attribute can have several instances; specify the Current Attribute.");
            }

            set.Replace(entry.Name, index, entry.Value, version);
            return set.Store(obj);
        }

        await service.UpdateAttributesAsync(context.Principal, uid, Change, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return version.IsV2
            ? KmipAttributeRequests.Payload(uid)
            : KmipAttributeRequests.Payload(uid, KmipAttributeRequests.Encode(entry.Name, index, entry.Value));
    }
}
