using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Converts attributes between the KMIP 1.x and 2.x wire forms and the core model.
/// </summary>
public static class KmipAttributes
{
    /// <summary>Attribute names whose values the gateway interprets.</summary>
    public const string Name = "Name";

    /// <summary>The vendor attribute that reports when a destroyed object's material is deleted from the backend.</summary>
    public const string MaterialDeletionDateAttribute = "x-kg-material-deletion-date";

    /// <summary>The prefix of attribute names the gateway itself reports; clients cannot set them.</summary>
    public const string ReservedPrefix = "x-kg-";

    /// <summary>The most protocol attribute instances (custom and preserved attributes) one object keeps.</summary>
    public const int MaxProtocolAttributes = 128;

    /// <summary>The largest encoded value of one such attribute instance.</summary>
    public const int MaxAttributeValueBytes = 4096;

    private static readonly HashSet<string> SingleInstance = new(StringComparer.Ordinal)
    {
        "Cryptographic Algorithm", "Cryptographic Length", "Cryptographic Usage Mask", "Activation Date", "Object Type", "Sensitive", "Extractable", // fixed text: KMIP attribute name
    };

    /// <summary>The prefix of stored protocol attributes.</summary>
    internal const string ProtocolPrefix = "kmip:";

    /// <summary>The prefix of stored KMIP attribute values: "kmip:attr:{name}#{index}".</summary>
    internal const string AttrPrefix = ProtocolPrefix + "attr:";

    /// <summary>The prefix of stored name types: "kmip:nameType#{index}".</summary>
    internal const string NameTypePrefix = ProtocolPrefix + "nameType#";

    /// <summary>
    /// Informational attributes the gateway stores and returns unchanged, without enforcing any behaviour. Attributes
    /// with semantics the gateway does not implement are rejected rather than stored (no silent weakening).
    /// </summary>
    internal static readonly HashSet<string> Preserved = new(StringComparer.Ordinal)
    {
        "Contact Information", "Description", "Comment", "Application Specific Information", "Alternative Name", // fixed text: KMIP attribute name
        "Link", "Cryptographic Parameters", "Cryptographic Domain Parameters", "Key Format Type", "Quantum Safe", // fixed text: KMIP attribute name
        "Certificate Type", "Object Group Member", // fixed text: KMIP attribute name
    };

    /// <summary>Attributes that only the server sets.</summary>
    internal static readonly HashSet<string> ReadOnly = new(StringComparer.Ordinal)
    {
        "Unique Identifier", "State", "Initial Date", "Last Change Date", "Digest", "Lease Time", "Archive Date", // fixed text: KMIP attribute name
        "Destroy Date", "Compromise Date", "Compromise Occurrence Date", "Revocation Reason", "Original Creation Date", // fixed text: KMIP attribute name
        "Key Value Present", "Key Value Location", "Fresh", "Always Sensitive", "Never Extractable", "Random Number Generator", // fixed text: KMIP attribute name
        "Certificate Identifier", "Certificate Issuer", "Certificate Subject", "Certificate Length", "X.509 Certificate Identifier", // fixed text: KMIP attribute name
        "X.509 Certificate Issuer", "X.509 Certificate Subject", "Digital Signature Algorithm", "Usage Limits", // fixed text: KMIP attribute name
    };

    /// <summary>Parses KMIP 1.x Attribute structures.</summary>
    /// <param name="items">The Attribute items.</param>
    /// <returns>The attributes.</returns>
    public static IReadOnlyList<KmipAttributeEntry> ParseV1(IEnumerable<TtlvItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        List<KmipAttributeEntry> result = [];
        Dictionary<string, HashSet<int>> used = new(StringComparer.Ordinal);
        foreach (TtlvItem item in items)
        {
            TtlvItem name = item.Find(KmipTag.AttributeName) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeHasNoName.GetValue(c)));
            TtlvItem? index = item.Find(KmipTag.AttributeIndex);
            TtlvItem value = item.Find(KmipTag.AttributeValue) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeHasNoValue.GetValue(c)));
            if (name.Type != TtlvType.TextString || (index is not null && index.Type != TtlvType.Integer))
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeMalformed.GetValue(c)));
            }

            // An omitted index means the next instance of that name (defaulting every instance to 0
            // made a second instance silently overwrite the first). A repeated explicit index is refused.
            if (!used.TryGetValue(name.TextValue, out HashSet<int>? indexes))
            {
                indexes = [];
                used[name.TextValue] = indexes;
            }

            int position = index?.IntegerValue ?? Enumerable.Range(0, indexes.Count + 1).First(i => !indexes.Contains(i));
            if (position < 0 || !indexes.Add(position))
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeInstanceGivenTwice.GetValue(c)));
            }

            result.Add(new KmipAttributeEntry(name.TextValue, position, value));
        }

        return result;
    }

    /// <summary>Parses the children of a KMIP 2.x Attributes structure.</summary>
    /// <param name="attributes">The Attributes structure, or <see langword="null"/>.</param>
    /// <returns>The attributes, with indexes assigned in order per name.</returns>
    public static IReadOnlyList<KmipAttributeEntry> ParseV2(TtlvItem? attributes)
    {
        List<KmipAttributeEntry> result = [];
        if (attributes is null)
        {
            return result;
        }

        Dictionary<string, int> counts = new(StringComparer.Ordinal);
        foreach (TtlvItem item in attributes.Children)
        {
            string name;
            TtlvItem value;
            if (item.Tag == KmipTag.Attribute)
            {
                string vendor = item.Find(KmipTag.VendorIdentification)?.TextValue ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.VendorAttributeMalformed.GetValue(c)));
                string attrName = item.Find(KmipTag.AttributeName)?.TextValue ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.VendorAttributeMalformed.GetValue(c)));
                value = item.Find(KmipTag.AttributeValue) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.VendorAttributeMalformed.GetValue(c)));
                name = vendor + "-" + attrName;
            }
            else
            {
                name = KmipTagNames.GetName(item.Tag) ?? throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.AttributeTagNotRecognized.GetValue(c)));
                value = item;
            }

            int index = counts.TryGetValue(name, out int n) ? n : 0;
            counts[name] = index + 1;
            result.Add(new KmipAttributeEntry(name, index, value));
        }

        return result;
    }

    /// <summary>Encodes attributes in the wire form of the negotiated version.</summary>
    /// <param name="attributes">The attributes.</param>
    /// <param name="version">The version.</param>
    /// <returns>KMIP 1.x: Attribute structures; KMIP 2.x: one Attributes structure.</returns>
    public static IEnumerable<TtlvItem> Encode(IEnumerable<KmipAttributeEntry> attributes, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        return EncodeIterator(attributes, version);
    }

    private static IEnumerable<TtlvItem> EncodeIterator(IEnumerable<KmipAttributeEntry> attributes, KmipVersion version)
    {
        if (!version.IsV2)
        {
            foreach (KmipAttributeEntry a in attributes)
            {
                List<TtlvItem> children = [TtlvItem.TextString(KmipTag.AttributeName, a.Name)];
                if (a.Index > 0)
                {
                    children.Add(TtlvItem.Integer(KmipTag.AttributeIndex, a.Index));
                }

                children.Add(a.Value.WithTag(KmipTag.AttributeValue));
                yield return TtlvItem.Structure(KmipTag.Attribute, children);
            }

            yield break;
        }

        List<TtlvItem> items = [];
        foreach (KmipAttributeEntry a in attributes)
        {
            if (KmipTagNames.TryGetTag(a.Name, out KmipTag tag) && !IsCustom(a.Name))
            {
                items.Add(a.Value.WithTag(tag));
            }
            else
            {
                int dash = a.Name.IndexOf('-', StringComparison.Ordinal);
                items.Add(TtlvItem.Structure(
                    KmipTag.Attribute,
                    TtlvItem.TextString(KmipTag.VendorIdentification, dash > 0 ? a.Name[..dash] : "x"),
                    TtlvItem.TextString(KmipTag.AttributeName, dash > 0 ? a.Name[(dash + 1)..] : a.Name),
                    a.Value.WithTag(KmipTag.AttributeValue)));
            }
        }

        yield return TtlvItem.Structure(KmipTag.Attributes, items);
    }

    /// <summary>
    /// Applies client-supplied attributes of a Register request to a core request.
    /// </summary>
    /// <param name="attributes">The attributes.</param>
    /// <param name="request">The request so far.</param>
    /// <param name="version">The negotiated version.</param>
    /// <returns>The updated request.</returns>
    public static RegisterRequest ApplyToRegister(IReadOnlyList<KmipAttributeEntry> attributes, RegisterRequest request, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        ArgumentNullException.ThrowIfNull(request);
        List<string> names = [.. request.Names];
        List<string> groups = [.. request.Groups];
        Dictionary<string, string> preserved = new(request.ProtocolAttributes, StringComparer.Ordinal);
        string algorithm = request.Algorithm;
        int? length = request.LengthBits, mask = request.UsageMask;
        DateTimeOffset? activation = request.ActivationDate;
        HashSet<string> single = new(StringComparer.Ordinal);

        foreach (KmipAttributeEntry a in attributes)
        {
            if (SingleInstance.Contains(a.Name) && !single.Add(a.Name))
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.SingleInstanceAttributeGivenTwice.GetValue(c)));
            }

            if (IsReservedForServer(a.Name))
            {
                throw new KmipException(version.IsV2 ? KmipResultReason.ReadOnlyAttribute : KmipResultReason.InvalidField, new LocalizedMessage(c => KmipMessages.ReservedAttributeNames.Filled(c, ReservedPrefix)));
            }

            switch (a.Name)
            {
                case Name:
                {
                    TtlvItem value = a.Value.Find(KmipTag.NameValue) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NameHasNoNameValue.GetValue(c)));
                    TtlvItem? type = a.Value.Find(KmipTag.NameType);
                    if (value.Type != TtlvType.TextString)
                    {
                        throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NameValueMustBeText.GetValue(c)));
                    }

                    if (type is not null && type.EnumerationValue != (uint)KmipNameType.UninterpretedTextString)
                    {
                        preserved[string.Create(CultureInfo.InvariantCulture, $"{ProtocolPrefix}nameType#{names.Count}")] = type.EnumerationValue.ToString(CultureInfo.InvariantCulture);
                    }

                    names.Add(value.TextValue);
                    break;
                }

                case "Object Group": // fixed text: KMIP attribute name
                    groups.Add(RequireType(a, TtlvType.TextString).TextValue);
                    break;
                case "Cryptographic Algorithm": // fixed text: KMIP attribute name
                    algorithm = AlgorithmName(RequireType(a, TtlvType.Enumeration).EnumerationValue);
                    break;
                case "Cryptographic Length": // fixed text: KMIP attribute name
                    length = RequireType(a, TtlvType.Integer).IntegerValue;
                    break;
                case "Cryptographic Usage Mask": // fixed text: KMIP attribute name
                    mask = RequireType(a, TtlvType.Integer).IntegerValue;
                    break;
                case "Activation Date": // fixed text: KMIP attribute name
                    activation = RequireType(a, TtlvType.DateTime).TryGetDateTime(out DateTimeOffset date)
                        ? date
                        : throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.ActivationDateOutOfRange.GetValue(c)));
                    break;
                case "Object Type": // fixed text: KMIP attribute name
                    break; // checked against the payload by the caller
                case "Sensitive" when RequireType(a, TtlvType.Boolean).BooleanValue:
                    throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.SensitiveObjectsNotSupported.GetValue(c)));
                case "Extractable" when !RequireType(a, TtlvType.Boolean).BooleanValue:
                    throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.NonExtractableObjectsNotSupported.GetValue(c)));
                case "Sensitive":
                case "Extractable":
                    preserved[ProtocolKey(a)] = Convert.ToBase64String(TtlvWriter.Encode(a.Value));
                    break;
                default:
                    if (ReadOnly.Contains(a.Name))
                    {
                        throw new KmipException(
                            version.IsV2 ? KmipResultReason.ReadOnlyAttribute : KmipResultReason.InvalidField,
                            new LocalizedMessage(c => KmipMessages.ServerManagedAttribute.GetValue(c)));
                    }

                    if (!Preserved.Contains(a.Name) && !IsCustom(a.Name))
                    {
                        throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.AttributeNotSupported.GetValue(c)));
                    }

                    preserved[ProtocolKey(a)] = Convert.ToBase64String(TtlvWriter.Encode(a.Value));
                    break;
            }
        }

        CheckLimits(preserved);

        return request with
        {
            Names = names,
            Groups = groups,
            Algorithm = algorithm,
            LengthBits = length,
            UsageMask = mask,
            ActivationDate = activation,
            ProtocolAttributes = preserved,
        };
    }

    /// <summary>Returns all attributes of an object, as the server reports them.</summary>
    /// <param name="obj">The object.</param>
    /// <returns>The attributes.</returns>
    public static IReadOnlyList<KmipAttributeEntry> FromObject(ManagedObject obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        List<KmipAttributeEntry> result =
        [
            new("Unique Identifier", 0, TtlvItem.TextString(KmipTag.UniqueIdentifier, obj.Uid)), // fixed text: KMIP attribute name
            new("Object Type", 0, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjects.ObjectTypeOf(obj.Kind))), // fixed text: KMIP attribute name
        ];

        for (int i = 0; i < obj.Names.Count; i++)
        {
            uint nameType = obj.ProtocolAttributes.TryGetValue(string.Create(CultureInfo.InvariantCulture, $"{ProtocolPrefix}nameType#{i}"), out string? t)
                ? uint.Parse(t, CultureInfo.InvariantCulture)
                : (uint)KmipNameType.UninterpretedTextString;
            result.Add(new(Name, i, TtlvItem.Structure(
                KmipTag.Name,
                TtlvItem.TextString(KmipTag.NameValue, obj.Names[i]),
                TtlvItem.Enumeration(KmipTag.NameType, nameType))));
        }

        for (int i = 0; i < obj.Groups.Count; i++)
        {
            result.Add(new("Object Group", i, TtlvItem.TextString(KmipTag.ObjectGroup, obj.Groups[i]))); // fixed text: KMIP attribute name
        }

        if (AlgorithmValue(obj.Algorithm) is { } alg)
        {
            result.Add(new("Cryptographic Algorithm", 0, TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, alg))); // fixed text: KMIP attribute name
        }

        if (obj.LengthBits is { } length)
        {
            result.Add(new("Cryptographic Length", 0, TtlvItem.Integer(KmipTag.CryptographicLength, length))); // fixed text: KMIP attribute name
        }

        if (obj.UsageMask is { } mask)
        {
            result.Add(new("Cryptographic Usage Mask", 0, TtlvItem.Integer(KmipTag.CryptographicUsageMask, mask))); // fixed text: KMIP attribute name
        }

        result.Add(new("State", 0, TtlvItem.Enumeration(KmipTag.State, (uint)obj.State)));
        result.Add(new("Initial Date", 0, TtlvItem.DateTime(KmipTag.InitialDate, obj.Created))); // fixed text: KMIP attribute name
        result.Add(new("Last Change Date", 0, TtlvItem.DateTime(KmipTag.LastChangeDate, obj.LastChange))); // fixed text: KMIP attribute name
        if (obj.ActivationDate is { } activation)
        {
            result.Add(new("Activation Date", 0, TtlvItem.DateTime(KmipTag.ActivationDate, activation))); // fixed text: KMIP attribute name
        }

        AddDate(result, "Deactivation Date", KmipTag.DeactivationDate, obj.DeactivationDate); // fixed text: KMIP attribute name
        AddDate(result, "Destroy Date", KmipTag.DestroyDate, obj.DestroyDate); // fixed text: KMIP attribute name
        AddDate(result, "Compromise Date", KmipTag.CompromiseDate, obj.CompromiseDate); // fixed text: KMIP attribute name
        AddDate(result, "Compromise Occurrence Date", KmipTag.CompromiseOccurrenceDate, obj.CompromiseOccurrenceDate); // fixed text: KMIP attribute name
        if (obj.RevocationReasonCode is { } code)
        {
            List<TtlvItem> reason = [TtlvItem.Enumeration(KmipTag.RevocationReasonCode, (uint)code)];
            if (obj.RevocationMessage is { } message)
            {
                reason.Add(TtlvItem.TextString(KmipTag.RevocationMessage, message));
            }

            result.Add(new("Revocation Reason", 0, TtlvItem.Structure(KmipTag.RevocationReason, reason))); // fixed text: KMIP attribute name
        }

        if (obj.MaterialDeletionDate is { } deletion)
        {
            // When the backend copy of a destroyed object's material is handed over for deletion (per the namespace's destroy policy).
            result.Add(new(MaterialDeletionDateAttribute, 0, TtlvItem.DateTime(KmipTag.AttributeValue, deletion)));
        }

        foreach ((string key, string encoded) in obj.ProtocolAttributes.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            if (!key.StartsWith(ProtocolPrefix + "attr:", StringComparison.Ordinal))
            {
                continue;
            }

            int hash = key.LastIndexOf('#');
            string name = key[(ProtocolPrefix.Length + 5)..hash];
            int index = int.Parse(key.AsSpan(hash + 1), CultureInfo.InvariantCulture);
            result.Add(new(name, index, TtlvReader.Read(Convert.FromBase64String(encoded))));
        }

        return result;
    }

    /// <summary>Encodes a KMIP 2.x Attribute Reference for an attribute name.</summary>
    /// <param name="name">The attribute name.</param>
    /// <returns>An enumeration (standard attributes) or a vendor structure.</returns>
    public static TtlvItem Reference(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!IsCustom(name) && KmipTagNames.TryGetTag(name, out KmipTag tag))
        {
            return TtlvItem.Enumeration(KmipTag.AttributeReference, (uint)tag);
        }

        int dash = name.IndexOf('-', StringComparison.Ordinal);
        return TtlvItem.Structure(
            KmipTag.AttributeReference,
            TtlvItem.TextString(KmipTag.VendorIdentification, dash > 0 ? name[..dash] : "x"),
            TtlvItem.TextString(KmipTag.AttributeName, dash > 0 ? name[(dash + 1)..] : name));
    }

    /// <summary>Decodes a KMIP 2.x Attribute Reference to an attribute name.</summary>
    /// <param name="reference">The reference.</param>
    /// <returns>The name.</returns>
    public static string ReferenceName(TtlvItem reference)
    {
        ArgumentNullException.ThrowIfNull(reference);
        if (reference.Type == TtlvType.Enumeration)
        {
            return KmipTagNames.GetName((KmipTag)reference.EnumerationValue) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.UnknownAttributeReference.GetValue(c)));
        }

        string vendor = reference.Find(KmipTag.VendorIdentification)?.TextValue ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.VendorAttributeReferenceMalformed.GetValue(c)));
        string attr = reference.Find(KmipTag.AttributeName)?.TextValue ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.VendorAttributeReferenceMalformed.GetValue(c)));
        return vendor + "-" + attr;
    }

    private static void AddDate(List<KmipAttributeEntry> result, string name, KmipTag tag, DateTimeOffset? value)
    {
        if (value is { } v)
        {
            result.Add(new(name, 0, TtlvItem.DateTime(tag, v)));
        }
    }

    /// <summary>Gets the enumeration value of an algorithm name, or <see langword="null"/>.</summary>
    /// <param name="algorithm">The algorithm name, for example "AES".</param>
    /// <returns>The value.</returns>
    public static uint? AlgorithmValue(string? algorithm)
        => !string.IsNullOrEmpty(algorithm) && Enum.TryParse(algorithm, ignoreCase: false, out KmipCryptographicAlgorithm value) && value != KmipCryptographicAlgorithm.None
            ? (uint)value
            : null;

    /// <summary>Gets the name of an algorithm enumeration value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The name.</returns>
    public static string AlgorithmName(uint value)
        => Enum.IsDefined((KmipCryptographicAlgorithm)value) && value != 0
            ? ((KmipCryptographicAlgorithm)value).ToString()
            : throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.CryptographicAlgorithmNotRecognized.GetValue(c)));

    /// <summary>Gets a value indicating whether a name is a client's custom attribute.</summary>
    /// <param name="name">The name.</param>
    /// <returns>
    /// <see langword="true"/> for "x-" names outside the gateway's reserved prefix. "y-" names are reserved for servers by
    /// KMIP and this server creates none, so a client cannot set them.
    /// </returns>
    internal static bool IsCustom(string name)
        => name.StartsWith("x-", StringComparison.Ordinal) && !IsReservedForServer(name);

    /// <summary>
    /// Gets a value indicating whether a client may not set an attribute name: the gateway's reserved prefix in any
    /// case (a store or a reader may compare without case), and KMIP's server-only "y-" prefix.
    /// </summary>
    /// <param name="name">The name.</param>
    /// <returns><see langword="true"/> if the name is refused from clients.</returns>
    internal static bool IsReservedForServer(string name)
        => name.StartsWith(ReservedPrefix, StringComparison.OrdinalIgnoreCase) || name.StartsWith("y-", StringComparison.Ordinal);

    /// <summary>
    /// Bounds the protocol attributes kept on one object (otherwise one principal could grow a
    /// metadata document without limit): at most <see cref="MaxProtocolAttributes"/> entries of at most
    /// <see cref="MaxAttributeValueBytes"/> encoded bytes each.
    /// </summary>
    /// <param name="protocolAttributes">The protocol attributes of the object.</param>
    internal static void CheckLimits(IReadOnlyDictionary<string, string> protocolAttributes)
    {
        // Values are stored base64: a value of MaxAttributeValueBytes bytes is at most this many characters.
        const int maxEncodedChars = ((MaxAttributeValueBytes + 2) / 3) * 4;
        List<KeyValuePair<string, string>> attributes = [.. protocolAttributes.Where(p => p.Key.StartsWith(AttrPrefix, StringComparison.Ordinal))];
        if (attributes.Count > MaxProtocolAttributes || attributes.Exists(p => p.Value.Length > maxEncodedChars))
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.TooManyAttributeInstances.Filled(c, MaxProtocolAttributes, MaxAttributeValueBytes)));
        }
    }

    private static string ProtocolKey(KmipAttributeEntry a)
        => string.Create(CultureInfo.InvariantCulture, $"{ProtocolPrefix}attr:{a.Name}#{a.Index}");

    private static TtlvItem RequireType(KmipAttributeEntry a, TtlvType type)
        => a.Value.Type == type ? a.Value : throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeValueWrongType.GetValue(c)));
}
