using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Conversions between KMIP managed objects and core objects.
/// </summary>
public static class KmipObjects
{
    private const string SecretDataTypeKey = "kmip:secretDataType";
    private const string OpaqueDataTypeKey = "kmip:opaqueDataType";

    /// <summary>Maps a core kind to a KMIP object type.</summary>
    /// <param name="kind">The kind.</param>
    /// <returns>The object type.</returns>
    public static KmipObjectType ObjectTypeOf(ManagedObjectKind kind) => kind switch
    {
        ManagedObjectKind.SymmetricKey => KmipObjectType.SymmetricKey,
        ManagedObjectKind.SecretData => KmipObjectType.SecretData,
        ManagedObjectKind.OpaqueData => KmipObjectType.OpaqueObject,
        _ => KmipObjectType.None,
    };

    /// <summary>Maps a KMIP object type to a core kind.</summary>
    /// <param name="type">The object type.</param>
    /// <returns>The kind.</returns>
    /// <exception cref="KmipException">The object type is not supported.</exception>
    public static ManagedObjectKind KindOf(uint type) => (KmipObjectType)type switch
    {
        KmipObjectType.SymmetricKey => ManagedObjectKind.SymmetricKey,
        KmipObjectType.SecretData => ManagedObjectKind.SecretData,
        KmipObjectType.OpaqueObject => ManagedObjectKind.OpaqueData,
        _ => throw KmipException.NotSupported("Only Symmetric Key, Secret Data and Opaque Object are supported."),
    };

    /// <summary>
    /// Extracts the material and object-level attributes from the object structure of a Register request.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="obj">The object structure.</param>
    /// <param name="request">A request with placeholder material; the result carries the real material.</param>
    /// <returns>The request with material and key-block attributes.</returns>
    public static RegisterRequest ReadObject(ManagedObjectKind kind, TtlvItem obj, RegisterRequest request)
    {
        ArgumentNullException.ThrowIfNull(obj);
        ArgumentNullException.ThrowIfNull(request);
        Dictionary<string, string> attrs = new(request.ProtocolAttributes, StringComparer.Ordinal);
        switch (kind)
        {
            case ManagedObjectKind.OpaqueData:
            {
                TtlvItem type = Required(obj, KmipTag.OpaqueDataType, TtlvType.Enumeration);
                TtlvItem value = Required(obj, KmipTag.OpaqueDataValue, TtlvType.ByteString);
                attrs[OpaqueDataTypeKey] = type.EnumerationValue.ToString(CultureInfo.InvariantCulture);
                return request with { Material = KeyMaterial.CopyFrom(value.ByteStringValue.Span), ProtocolAttributes = attrs };
            }

            case ManagedObjectKind.SecretData:
            {
                TtlvItem type = Required(obj, KmipTag.SecretDataType, TtlvType.Enumeration);
                attrs[SecretDataTypeKey] = type.EnumerationValue.ToString(CultureInfo.InvariantCulture);
                (KeyMaterial material, _, _) = ReadKeyBlock(Required(obj, KmipTag.KeyBlock, TtlvType.Structure), KmipKeyFormatType.Opaque);
                return request with { Material = material, ProtocolAttributes = attrs };
            }

            default:
            {
                (KeyMaterial material, string? algorithm, int? length) = ReadKeyBlock(Required(obj, KmipTag.KeyBlock, TtlvType.Structure), KmipKeyFormatType.Raw);
                if (algorithm is not null && request.Algorithm.Length > 0 && !string.Equals(algorithm, request.Algorithm, StringComparison.Ordinal))
                {
                    material.Dispose();
                    throw KmipException.InvalidField("The Cryptographic Algorithm in the key block differs from the attributes.");
                }

                if (length is not null && request.LengthBits is not null && length != request.LengthBits)
                {
                    material.Dispose();
                    throw KmipException.InvalidField("The Cryptographic Length in the key block differs from the attributes.");
                }

                return request with
                {
                    Material = material,
                    Algorithm = request.Algorithm.Length > 0 ? request.Algorithm : algorithm ?? string.Empty,
                    LengthBits = request.LengthBits ?? length,
                };
            }
        }
    }

    /// <summary>Builds the object structure of a Get response.</summary>
    /// <param name="value">The object with material.</param>
    /// <param name="format">The requested key format, if any.</param>
    /// <returns>The object structure.</returns>
    public static TtlvItem WriteObject(ManagedObjectWithMaterial value, uint? format)
    {
        ArgumentNullException.ThrowIfNull(value);
        ManagedObject obj = value.Metadata;
        ReadOnlySpan<byte> material = value.Material.Span;
        switch (obj.Kind)
        {
            case ManagedObjectKind.OpaqueData:
                if (format is not null)
                {
                    throw new KmipException(KmipResultReason.KeyFormatTypeNotSupported, "Opaque objects have no key format.");
                }

                return TtlvItem.Structure(
                    KmipTag.OpaqueObject,
                    TtlvItem.Enumeration(KmipTag.OpaqueDataType, ParseStored(obj, OpaqueDataTypeKey)),
                    TtlvItem.ByteString(KmipTag.OpaqueDataValue, material));
            case ManagedObjectKind.SecretData:
                if (format is not null && format != (uint)KmipKeyFormatType.Opaque)
                {
                    throw new KmipException(KmipResultReason.KeyFormatTypeNotSupported, "Secret data is available in Opaque format only.");
                }

                return TtlvItem.Structure(
                    KmipTag.SecretData,
                    TtlvItem.Enumeration(KmipTag.SecretDataType, ParseStored(obj, SecretDataTypeKey)),
                    TtlvItem.Structure(
                        KmipTag.KeyBlock,
                        TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)KmipKeyFormatType.Opaque),
                        TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, material))));
            default:
            {
                KmipKeyFormatType keyFormat = format is null ? KmipKeyFormatType.Raw : (KmipKeyFormatType)format.Value;
                TtlvItem keyMaterial = keyFormat switch
                {
                    KmipKeyFormatType.Raw => TtlvItem.ByteString(KmipTag.KeyMaterial, material),
                    KmipKeyFormatType.TransparentSymmetricKey => TtlvItem.Structure(
                        KmipTag.KeyMaterial, TtlvItem.ByteString(KmipTag.Key, material)),
                    _ => throw new KmipException(KmipResultReason.KeyFormatTypeNotSupported, "Symmetric keys are available in Raw and Transparent Symmetric Key formats."),
                };
                List<TtlvItem> block =
                [
                    TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)keyFormat),
                    TtlvItem.Structure(KmipTag.KeyValue, keyMaterial),
                ];
                if (KmipAttributes.AlgorithmValue(obj.Algorithm) is { } alg)
                {
                    block.Add(TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, alg));
                }

                block.Add(TtlvItem.Integer(KmipTag.CryptographicLength, obj.LengthBits ?? (material.Length * 8)));
                return TtlvItem.Structure(KmipTag.SymmetricKey, TtlvItem.Structure(KmipTag.KeyBlock, block));
            }
        }
    }

    /// <summary>Returns a required child of the given type.</summary>
    /// <param name="parent">The parent.</param>
    /// <param name="tag">The tag.</param>
    /// <param name="type">The type.</param>
    /// <returns>The child.</returns>
    public static TtlvItem Required(TtlvItem parent, KmipTag tag, TtlvType type)
    {
        ArgumentNullException.ThrowIfNull(parent);
        TtlvItem item = parent.Find(tag) ?? throw KmipException.InvalidField($"A required field is missing: {KmipTagNames.GetName(tag) ?? tag.ToString()}.");
        return item.Type == type ? item : throw KmipException.InvalidField($"A field has the wrong type: {KmipTagNames.GetName(tag) ?? tag.ToString()}.");
    }

    private static uint ParseStored(ManagedObject obj, string key)
        => obj.ProtocolAttributes.TryGetValue(key, out string? v) ? uint.Parse(v, CultureInfo.InvariantCulture) : 1u;

    private static (KeyMaterial Material, string? Algorithm, int? Length) ReadKeyBlock(TtlvItem block, KmipKeyFormatType expected)
    {
        if (block.Find(KmipTag.KeyWrappingData) is not null)
        {
            throw KmipException.NotSupported("Registering wrapped keys is not supported.");
        }

        if (block.Find(KmipTag.KeyCompressionType) is not null)
        {
            throw KmipException.NotSupported("Key compression is not supported.");
        }

        uint format = Required(block, KmipTag.KeyFormatType, TtlvType.Enumeration).EnumerationValue;
        TtlvItem keyValue = Required(block, KmipTag.KeyValue, TtlvType.Structure);
        if (keyValue.Find(KmipTag.Attribute) is not null || keyValue.Find(KmipTag.Attributes) is not null)
        {
            throw KmipException.NotSupported("Attributes inside a Key Value are not supported; send them as request attributes.");
        }

        TtlvItem keyMaterial = keyValue.Find(KmipTag.KeyMaterial) ?? throw KmipException.InvalidField("The Key Value has no Key Material.");
        ReadOnlyMemory<byte> bytes;
        if (format == (uint)expected && keyMaterial.Type == TtlvType.ByteString)
        {
            bytes = keyMaterial.ByteStringValue;
        }
        else if (expected == KmipKeyFormatType.Raw && format == (uint)KmipKeyFormatType.TransparentSymmetricKey && keyMaterial.Type == TtlvType.Structure)
        {
            bytes = Required(keyMaterial, KmipTag.Key, TtlvType.ByteString).ByteStringValue;
        }
        else
        {
            throw new KmipException(KmipResultReason.KeyFormatTypeNotSupported, "The key format is not supported for this object type.");
        }

        if (bytes.Length == 0)
        {
            throw KmipException.InvalidField("The key material is empty.");
        }

        string? algorithm = block.Find(KmipTag.CryptographicAlgorithm) is { Type: TtlvType.Enumeration } a ? KmipAttributes.AlgorithmName(a.EnumerationValue) : null;
        int? length = block.Find(KmipTag.CryptographicLength) is { Type: TtlvType.Integer } l ? l.IntegerValue : null;
        return (KeyMaterial.CopyFrom(bytes.Span), algorithm, length);
    }
}
