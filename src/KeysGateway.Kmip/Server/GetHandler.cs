using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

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
            throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.KeyWrappingOnGetNotSupported.GetValue(c)));
        }

        if (payload?.Find(KmipTag.KeyCompressionType) is not null)
        {
            throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.KeyCompressionNotSupported.GetValue(c)));
        }

        if (payload?.Find(KmipTag.KeyWrapType) is { } wrapType && wrapType.EnumerationValue != (uint)KmipKeyWrapType.AsRegistered)
        {
            throw new KmipException(KmipResultReason.KeyWrapTypeNotSupported, new LocalizedMessage(c => KmipMessages.OnlyAsRegisteredKeyWrapType.GetValue(c)));
        }

        uint? format = payload?.Find(KmipTag.KeyFormatType)?.EnumerationValue;
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            string requested = format is { } f
                ? (Enum.GetName((KmipKeyFormatType)f) ?? f.ToString(CultureInfo.InvariantCulture))
                : KmipMessages.DetailDefault.CurrentValue;
            context.Logger.LogGetRequested(uid, context.Principal.Id, requested);
        }

        using ManagedObjectWithMaterial value = await service.GetAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return TtlvItem.Structure(
            KmipTag.ResponsePayload,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjects.ObjectTypeOf(value.Metadata.Kind)),
            TtlvItem.TextString(KmipTag.UniqueIdentifier, uid),
            KmipObjects.WriteObject(value, format));
    }
}
