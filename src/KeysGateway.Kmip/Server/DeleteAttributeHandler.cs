using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Delete Attribute (KMIP 1.4 §4.16; 2.0 §6.1.11). Removes instances of a client-modifiable attribute.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class DeleteAttributeHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.DeleteAttribute;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipVersion version = context.Version;
        string name;
        int index = 0;
        KmipAttributeEntry? current = null;
        bool all = false;
        if (version.IsV2)
        {
            current = KmipAttributeRequests.V2(payload, KmipTag.CurrentAttribute);
            if (current is not null)
            {
                name = current.Name;
            }
            else
            {
                TtlvItem reference = payload?.Find(KmipTag.AttributeReference)
                    ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.CurrentAttributeOrReferenceRequired.GetValue(c)));
                name = KmipAttributes.ReferenceName(reference);
                all = true;
            }
        }
        else
        {
            TtlvItem nameItem = payload?.Find(KmipTag.AttributeName) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeNameMissing.GetValue(c)));
            name = nameItem.TextValue;
            index = payload.Find(KmipTag.AttributeIndex)?.IntegerValue ?? 0;
        }

        TtlvItem? removed = null;
        ManagedObject Change(ManagedObject obj)
        {
            KmipAttributeSet.CheckModifiable(name, obj, version);
            KmipAttributeSet set = KmipAttributeSet.Load(obj);
            if (all)
            {
                int count = set.Get(name).Count;
                if (count == 0)
                {
                    throw new KmipException(KmipResultReason.AttributeNotFound, new LocalizedMessage(c => KmipMessages.ObjectHasNoSuchAttribute.GetValue(c)));
                }

                for (int i = count - 1; i >= 0; i--)
                {
                    set.Remove(name, i, version);
                }
            }
            else
            {
                index = current is null ? index : set.IndexOf(name, current.Value);
                removed = set.Remove(name, index, version);
            }

            return set.Store(obj);
        }

        await service.UpdateAttributesAsync(context.Principal, uid, Change, cancellationToken).ConfigureAwait(false);
        if (all)
        {
            context.Logger.LogAttributeDeletingAll(uid, context.Principal.Id, name);
        }
        else
        {
            KmipHandlerLog.AttributeChange(context, Operation, uid, name, index);
        }

        context.IdPlaceholder = uid;
        return version.IsV2 || removed is null
            ? KmipAttributeRequests.Payload(uid)
            : KmipAttributeRequests.Payload(uid, KmipAttributeRequests.Encode(name, index, removed));
    }
}
