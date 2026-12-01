using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Get (KMIP 1.4 §4.11; 2.0 §6.1.22): returns the object with its material, in Raw format by default.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class GetHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Get;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        if (payload?.Find(KmipTag.KeyWrappingSpecification) is not null)
        {
            throw KmipException.NotSupported("Key wrapping on Get is not supported.");
        }

        if (payload?.Find(KmipTag.KeyCompressionType) is not null)
        {
            throw KmipException.NotSupported("Key compression is not supported.");
        }

        if (payload?.Find(KmipTag.KeyWrapType) is { } wrapType && wrapType.EnumerationValue != (uint)KmipKeyWrapType.AsRegistered)
        {
            throw new KmipException(KmipResultReason.KeyWrapTypeNotSupported, "Only the As Registered key wrap type is supported.");
        }

        uint? format = payload?.Find(KmipTag.KeyFormatType)?.EnumerationValue;
        using ManagedObjectWithMaterial value = await service.GetAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return TtlvItem.Structure(
            KmipTag.ResponsePayload,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjects.ObjectTypeOf(value.Metadata.Kind)),
            TtlvItem.TextString(KmipTag.UniqueIdentifier, uid),
            KmipObjects.WriteObject(value, format));
    }
}
