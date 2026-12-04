using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Register (KMIP 1.4 §4.3; 2.0 §6.1.43): stores client-supplied material.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class RegisterHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Register;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (payload is null)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.RequestPayloadMissing.GetValue(c)));
        }

        ManagedObjectKind kind = KmipObjects.KindOf(KmipObjects.Required(payload, KmipTag.ObjectType, TtlvType.Enumeration).EnumerationValue);
        IReadOnlyList<KmipAttributeEntry> attributes;
        if (context.Version.IsV2)
        {
            if (payload.Find(KmipTag.ProtectionStorageMasks) is not null)
            {
                throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.ProtectionStorageMasksNotSupported.GetValue(c)));
            }

            attributes = KmipAttributes.ParseV2(payload.Find(KmipTag.Attributes));
        }
        else
        {
            TtlvItem? template = payload.Find(KmipTag.TemplateAttribute);
            if (template?.Find(KmipTag.Name) is not null)
            {
                throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.TemplatesNotSupported.GetValue(c)));
            }

            attributes = KmipAttributes.ParseV1(template?.FindAll(KmipTag.Attribute) ?? []);
        }

        KmipHandlerLog.TraceParsed(context.Logger, Operation, attributes);
        if (attributes.FirstOrDefault(a => string.Equals(a.Name, "Object Type", StringComparison.Ordinal)) is { } declared && KmipObjects.KindOf(declared.Value.EnumerationValue) != kind) // fixed text: KMIP attribute name
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.ObjectTypeAttributeDiffers.GetValue(c)));
        }

        KmipTag objectTag = KmipObjects.ObjectTypeOf(kind) switch
        {
            KmipObjectType.SymmetricKey => KmipTag.SymmetricKey,
            KmipObjectType.SecretData => KmipTag.SecretData,
            _ => KmipTag.OpaqueObject,
        };
        TtlvItem obj = KmipObjects.Required(payload, objectTag, TtlvType.Structure);

        using KeyMaterial placeholder = KeyMaterial.CopyFrom([0]);
        RegisterRequest request = new() { Kind = kind, Material = placeholder };
        request = KmipAttributes.ApplyToRegister(attributes, request, context.Version);
        request = KmipObjects.ReadObject(kind, obj, request);
        using KeyMaterial material = request.Material;
        KmipHandlerLog.TraceMapped(context.Logger, Operation, request);
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogRegisterRequested(
                context.Principal.Id,
                kind,
                KmipHandlerLog.Value(request.Algorithm),
                KmipHandlerLog.Value(request.LengthBits),
                material.Length,
                KmipHandlerLog.Value(request.UsageMask),
                KmipHandlerLog.List(request.Names),
                KmipHandlerLog.List(request.Groups));
        }

        ManagedObject created = await service.RegisterAsync(context.Principal, request, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = created.Uid;
        return TtlvItem.Structure(KmipTag.ResponsePayload, TtlvItem.TextString(KmipTag.UniqueIdentifier, created.Uid));
    }
}
