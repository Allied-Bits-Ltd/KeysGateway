using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
            throw KmipException.InvalidField("The request payload is missing.");
        }

        ManagedObjectKind kind = KmipObjects.KindOf(KmipObjects.Required(payload, KmipTag.ObjectType, TtlvType.Enumeration).EnumerationValue);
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

        if (attributes.FirstOrDefault(a => string.Equals(a.Name, "Object Type", StringComparison.Ordinal)) is { } declared && KmipObjects.KindOf(declared.Value.EnumerationValue) != kind)
        {
            throw KmipException.InvalidField("The Object Type attribute differs from the request.");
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

        ManagedObject created = await service.RegisterAsync(context.Principal, request, cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = created.Uid;
        return TtlvItem.Structure(KmipTag.ResponsePayload, TtlvItem.TextString(KmipTag.UniqueIdentifier, created.Uid));
    }
}
