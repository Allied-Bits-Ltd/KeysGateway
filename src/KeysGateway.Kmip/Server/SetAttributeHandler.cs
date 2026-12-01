using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
            throw new KmipException(KmipResultReason.OperationNotSupported, "Set Attribute is a KMIP 2.0 operation.");
        }

        string uid = context.ResolveUniqueIdentifier(payload);
        KmipAttributeEntry entry = KmipAttributeRequests.V2(payload, KmipTag.NewAttribute) ?? throw KmipException.InvalidField("The New Attribute is missing.");
        if (KmipAttributeSet.IsMultiInstance(entry.Name))
        {
            throw new KmipException(KmipResultReason.MultiValuedAttribute, "Set Attribute applies to single-instance attributes only.");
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
        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
