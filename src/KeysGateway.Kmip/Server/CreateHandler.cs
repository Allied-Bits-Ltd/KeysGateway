using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
            throw KmipException.InvalidField("The request payload is missing.");
        }

        uint objectType = KmipObjects.Required(payload, KmipTag.ObjectType, TtlvType.Enumeration).EnumerationValue;
        if (objectType != (uint)KmipObjectType.SymmetricKey)
        {
            throw KmipException.NotSupported("Create generates symmetric keys only.");
        }

        IReadOnlyList<KmipAttributeEntry> attributes;
        if (context.Version.IsV2)
        {
            if (payload.Find(KmipTag.ProtectionStorageMasks) is not null)
            {
                throw KmipException.NotSupported("Protection Storage Masks are not supported.");
            }

            attributes = KmipAttributes.ParseV2(payload.Find(KmipTag.Attributes));
        }
        else
        {
            TtlvItem? template = payload.Find(KmipTag.TemplateAttribute);
            if (template?.Find(KmipTag.Name) is not null)
            {
                throw KmipException.NotSupported("Templates are not supported.");
            }

            attributes = KmipAttributes.ParseV1(template?.FindAll(KmipTag.Attribute) ?? []);
        }

        if (attributes.FirstOrDefault(a => string.Equals(a.Name, "Object Type", StringComparison.Ordinal)) is { } declared
            && declared.Value.EnumerationValue != objectType)
        {
            throw KmipException.InvalidField("The Object Type attribute differs from the request.");
        }

        using KeyMaterial placeholder = KeyMaterial.CopyFrom([0]);
        RegisterRequest parsed = KmipAttributes.ApplyToRegister(attributes, new RegisterRequest { Kind = ManagedObjectKind.SymmetricKey, Material = placeholder }, context.Version);
        if (parsed.Algorithm.Length == 0 || parsed.LengthBits is not { } length)
        {
            throw KmipException.InvalidField("Create needs the Cryptographic Algorithm and Cryptographic Length attributes.");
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
