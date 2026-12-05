using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Add Attribute (KMIP 1.4 §4.14; 2.0 §6.1.3). Adds an instance of a client-modifiable attribute.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class AddAttributeHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.AddAttribute;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        KmipVersion version = context.Version;
        KmipAttributeEntry entry = version.IsV2
            ? KmipAttributeRequests.V2(payload, KmipTag.NewAttribute) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NewAttributeMissing.GetValue(c)))
            : KmipAttributeRequests.V1(payload, allowIndex: false);

        int index = 0;
        ManagedObject Change(ManagedObject obj)
        {
            KmipAttributeSet.CheckModifiable(entry.Name, obj, version);
            KmipAttributeSet set = KmipAttributeSet.Load(obj);
            index = set.Add(entry.Name, entry.Value, version);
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
