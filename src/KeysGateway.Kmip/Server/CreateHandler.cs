using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Create (KMIP 1.4 §4.1; 2.0 §6.1.8): generates an AES key (128, 192 or 256 bits) on the gateway.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class CreateHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Create;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (payload is null)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.RequestPayloadMissing.GetValue(c)));
        }

        uint objectType = KmipObjects.Required(payload, KmipTag.ObjectType, TtlvType.Enumeration).EnumerationValue;
        if (objectType != (uint)KmipObjectType.SymmetricKey)
        {
            throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.CreateSymmetricKeysOnly.GetValue(c)));
        }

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
        if (attributes.FirstOrDefault(a => string.Equals(a.Name, "Object Type", StringComparison.Ordinal)) is { } declared // fixed text: KMIP attribute name
            && declared.Value.EnumerationValue != objectType)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.ObjectTypeAttributeDiffers.GetValue(c)));
        }

        using KeyMaterial placeholder = KeyMaterial.CopyFrom([0]);
        RegisterRequest parsed = KmipAttributes.ApplyToRegister(attributes, new RegisterRequest { Kind = ManagedObjectKind.SymmetricKey, Material = placeholder }, context.Version);
        KmipHandlerLog.TraceMapped(context.Logger, Operation, parsed);
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogCreateRequested(
                context.Principal.Id,
                KmipHandlerLog.Value(parsed.Algorithm),
                KmipHandlerLog.Value(parsed.LengthBits),
                KmipHandlerLog.Value(parsed.UsageMask),
                KmipHandlerLog.List(parsed.Names),
                KmipHandlerLog.List(parsed.Groups),
                KmipHandlerLog.Value(parsed.ActivationDate));
        }

        if (parsed.Algorithm.Length == 0 || parsed.LengthBits is not { } length)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.CreateNeedsAlgorithmAndLength.GetValue(c)));
        }

        ManagedObject created = await service.CreateAsync(
            context.Principal,
            new CreateKeyRequest
            {
                Algorithm = parsed.Algorithm,
                LengthBits = length,
                UsageMask = parsed.UsageMask,
                Names = parsed.Names,
                Groups = parsed.Groups,
                ActivationDate = parsed.ActivationDate,
                ProtocolAttributes = parsed.ProtocolAttributes,
            },
            cancellationToken).ConfigureAwait(false);

        context.IdPlaceholder = created.Uid;
        return TtlvItem.Structure(
            KmipTag.ResponsePayload,
            TtlvItem.Enumeration(KmipTag.ObjectType, objectType),
            TtlvItem.TextString(KmipTag.UniqueIdentifier, created.Uid));
    }
}
