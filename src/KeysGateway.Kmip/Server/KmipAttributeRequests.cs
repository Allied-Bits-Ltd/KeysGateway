using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Reads the single attribute of an attribute-operation request and encodes KMIP 1.x attribute responses.
/// </summary>
internal static class KmipAttributeRequests
{
    /// <summary>Reads the Attribute structure of a KMIP 1.x request.</summary>
    /// <param name="payload">The payload.</param>
    /// <param name="allowIndex">Whether an Attribute Index may be given.</param>
    /// <returns>The attribute.</returns>
    public static KmipAttributeEntry V1(TtlvItem? payload, bool allowIndex)
    {
        TtlvItem attribute = payload?.Find(KmipTag.Attribute) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeMissing.GetValue(c)));
        if (!allowIndex && attribute.Find(KmipTag.AttributeIndex) is not null)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeIndexNotAllowed.GetValue(c)));
        }

        return KmipAttributes.ParseV1([attribute])[0];
    }

    /// <summary>Reads a KMIP 2.x New Attribute or Current Attribute structure.</summary>
    /// <param name="payload">The payload.</param>
    /// <param name="tag">The structure's tag.</param>
    /// <returns>The attribute, or <see langword="null"/> if the structure is absent.</returns>
    public static KmipAttributeEntry? V2(TtlvItem? payload, KmipTag tag)
    {
        TtlvItem? holder = payload?.Find(tag);
        if (holder is null)
        {
            return null;
        }

        if (holder.Type != TtlvType.Structure || holder.Children.Count != 1)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeHolderNeedsOneAttribute.GetValue(c)));
        }

        return KmipAttributes.ParseV2(holder)[0];
    }

    /// <summary>Encodes a KMIP 1.x response Attribute.</summary>
    /// <param name="name">The name.</param>
    /// <param name="index">The index.</param>
    /// <param name="value">The value.</param>
    /// <returns>The Attribute structure.</returns>
    public static TtlvItem Encode(string name, int index, TtlvItem value)
        => KmipAttributes.Encode([new KmipAttributeEntry(name, index, value)], KmipVersion.V14).Single();

    /// <summary>Builds a response payload holding the Unique Identifier and optional extra items.</summary>
    /// <param name="uid">The identifier.</param>
    /// <param name="extra">Further items.</param>
    /// <returns>The payload.</returns>
    public static TtlvItem Payload(string uid, params TtlvItem[] extra)
    {
        List<TtlvItem> children = [TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), .. extra];
        return TtlvItem.Structure(KmipTag.ResponsePayload, children);
    }
}
