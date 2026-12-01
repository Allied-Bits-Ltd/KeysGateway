using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
        "Cryptographic Algorithm", "Cryptographic Length", "Cryptographic Usage Mask", "Activation Date", "Object Type", "Sensitive", "Extractable",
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
        "Contact Information", "Description", "Comment", "Application Specific Information", "Alternative Name",
        "Link", "Cryptographic Parameters", "Cryptographic Domain Parameters", "Key Format Type", "Quantum Safe",
        "Certificate Type", "Object Group Member",
    };

    /// <summary>Attributes that only the server sets.</summary>
    internal static readonly HashSet<string> ReadOnly = new(StringComparer.Ordinal)
    {
        "Unique Identifier", "State", "Initial Date", "Last Change Date", "Digest", "Lease Time", "Archive Date",
        "Destroy Date", "Compromise Date", "Compromise Occurrence Date", "Revocation Reason", "Original Creation Date",
        "Key Value Present", "Key Value Location", "Fresh", "Always Sensitive", "Never Extractable", "Random Number Generator",
        "Certificate Identifier", "Certificate Issuer", "Certificate Subject", "Certificate Length", "X.509 Certificate Identifier",
        "X.509 Certificate Issuer", "X.509 Certificate Subject", "Digital Signature Algorithm", "Usage Limits",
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
            TtlvItem name = item.Find(KmipTag.AttributeName) ?? throw KmipException.InvalidField("An Attribute has no Attribute Name.");
            TtlvItem? index = item.Find(KmipTag.AttributeIndex);
            TtlvItem value = item.Find(KmipTag.AttributeValue) ?? throw KmipException.InvalidField("An Attribute has no Attribute Value.");
            if (name.Type != TtlvType.TextString || (index is not null && index.Type != TtlvType.Integer))
            {
                throw KmipException.InvalidField("An Attribute is malformed.");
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
                throw KmipException.InvalidField("An attribute instance is given twice.");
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
                string vendor = item.Find(KmipTag.VendorIdentification)?.TextValue ?? throw KmipException.InvalidField("A Vendor Attribute is malformed.");
                string attrName = item.Find(KmipTag.AttributeName)?.TextValue ?? throw KmipException.InvalidField("A Vendor Attribute is malformed.");
                value = item.Find(KmipTag.AttributeValue) ?? throw KmipException.InvalidField("A Vendor Attribute is malformed.");
                name = vendor + "-" + attrName;
            }
            else
            {
                name = KmipTagNames.GetName(item.Tag) ?? throw KmipException.NotSupported("An attribute tag is not recognized.");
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
                throw KmipException.InvalidField("A single-instance attribute is given twice.");
            }

            if (a.Name.StartsWith(ReservedPrefix, StringComparison.Ordinal))
            {
                throw new KmipException(version.IsV2 ? KmipResultReason.ReadOnlyAttribute : KmipResultReason.InvalidField, "The x-kg- attribute names are reserved for the gateway.");
            }

            switch (a.Name)
            {
                case Name:
                {
                    TtlvItem value = a.Value.Find(KmipTag.NameValue) ?? throw KmipException.InvalidField("A Name has no Name Value.");
                    TtlvItem? type = a.Value.Find(KmipTag.NameType);
                    if (value.Type != TtlvType.TextString)
                    {
                        throw KmipException.InvalidField("A Name Value must be a text string.");
                    }

                    if (type is not null && type.EnumerationValue != (uint)KmipNameType.UninterpretedTextString)
                    {
                        preserved[string.Create(CultureInfo.InvariantCulture, $"{ProtocolPrefix}nameType#{names.Count}")] = type.EnumerationValue.ToString(CultureInfo.InvariantCulture);
                    }

                    names.Add(value.TextValue);
                    break;
                }

                case "Object Group":
                    groups.Add(RequireType(a, TtlvType.TextString).TextValue);
                    break;
                case "Cryptographic Algorithm":
                    algorithm = AlgorithmName(RequireType(a, TtlvType.Enumeration).EnumerationValue);
                    break;
                case "Cryptographic Length":
                    length = RequireType(a, TtlvType.Integer).IntegerValue;
                    break;
                case "Cryptographic Usage Mask":
                    mask = RequireType(a, TtlvType.Integer).IntegerValue;
                    break;
                case "Activation Date":
                    activation = RequireType(a, TtlvType.DateTime).TryGetDateTime(out DateTimeOffset date)
                        ? date
                        : throw KmipException.InvalidField("The Activation Date is out of range.");
                    break;
                case "Object Type":
                    break; // checked against the payload by the caller
                case "Sensitive" when RequireType(a, TtlvType.Boolean).BooleanValue:
                    throw KmipException.NotSupported("Sensitive objects are not supported: the gateway returns key material to authorized clients.");
                case "Extractable" when !RequireType(a, TtlvType.Boolean).BooleanValue:
                    throw KmipException.NotSupported("Non-extractable objects are not supported for registered material.");
                case "Sensitive":
                case "Extractable":
                    preserved[ProtocolKey(a)] = Convert.ToBase64String(TtlvWriter.Encode(a.Value));
                    break;
                default:
                    if (ReadOnly.Contains(a.Name))
                    {
                        throw new KmipException(
                            version.IsV2 ? KmipResultReason.ReadOnlyAttribute : KmipResultReason.InvalidField,
                            "A server-managed attribute cannot be set by the client.");
                    }

                    if (!Preserved.Contains(a.Name) && !IsCustom(a.Name))
                    {
                        throw KmipException.NotSupported("An attribute is not supported by this gateway.");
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
            new("Unique Identifier", 0, TtlvItem.TextString(KmipTag.UniqueIdentifier, obj.Uid)),
            new("Object Type", 0, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjects.ObjectTypeOf(obj.Kind))),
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
            result.Add(new("Object Group", i, TtlvItem.TextString(KmipTag.ObjectGroup, obj.Groups[i])));
        }

        if (AlgorithmValue(obj.Algorithm) is { } alg)
        {
            result.Add(new("Cryptographic Algorithm", 0, TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, alg)));
        }

        if (obj.LengthBits is { } length)
        {
            result.Add(new("Cryptographic Length", 0, TtlvItem.Integer(KmipTag.CryptographicLength, length)));
        }

        if (obj.UsageMask is { } mask)
        {
            result.Add(new("Cryptographic Usage Mask", 0, TtlvItem.Integer(KmipTag.CryptographicUsageMask, mask)));
        }

        result.Add(new("State", 0, TtlvItem.Enumeration(KmipTag.State, (uint)obj.State)));
        result.Add(new("Initial Date", 0, TtlvItem.DateTime(KmipTag.InitialDate, obj.Created)));
        result.Add(new("Last Change Date", 0, TtlvItem.DateTime(KmipTag.LastChangeDate, obj.LastChange)));
        if (obj.ActivationDate is { } activation)
        {
            result.Add(new("Activation Date", 0, TtlvItem.DateTime(KmipTag.ActivationDate, activation)));
        }

        AddDate(result, "Deactivation Date", KmipTag.DeactivationDate, obj.DeactivationDate);
        AddDate(result, "Destroy Date", KmipTag.DestroyDate, obj.DestroyDate);
        AddDate(result, "Compromise Date", KmipTag.CompromiseDate, obj.CompromiseDate);
        AddDate(result, "Compromise Occurrence Date", KmipTag.CompromiseOccurrenceDate, obj.CompromiseOccurrenceDate);
        if (obj.RevocationReasonCode is { } code)
        {
            List<TtlvItem> reason = [TtlvItem.Enumeration(KmipTag.RevocationReasonCode, (uint)code)];
            if (obj.RevocationMessage is { } message)
            {
                reason.Add(TtlvItem.TextString(KmipTag.RevocationMessage, message));
            }

            result.Add(new("Revocation Reason", 0, TtlvItem.Structure(KmipTag.RevocationReason, reason)));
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
            return KmipTagNames.GetName((KmipTag)reference.EnumerationValue) ?? throw KmipException.InvalidField("Unknown attribute reference.");
        }

        string vendor = reference.Find(KmipTag.VendorIdentification)?.TextValue ?? throw KmipException.InvalidField("A vendor attribute reference is malformed.");
        string attr = reference.Find(KmipTag.AttributeName)?.TextValue ?? throw KmipException.InvalidField("A vendor attribute reference is malformed.");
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
            : throw KmipException.InvalidField("The Cryptographic Algorithm is not recognized.");

    /// <summary>Gets a value indicating whether a name is a vendor (custom) attribute.</summary>
    /// <param name="name">The name.</param>
    /// <returns><see langword="true"/> for "x-" and "y-" names.</returns>
    internal static bool IsCustom(string name)
        => (name.StartsWith("x-", StringComparison.Ordinal) || name.StartsWith("y-", StringComparison.Ordinal)) && !name.StartsWith(ReservedPrefix, StringComparison.Ordinal);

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
            throw KmipException.InvalidField($"An object may keep at most {MaxProtocolAttributes} attribute instances of at most {MaxAttributeValueBytes} bytes each.");
        }
    }

    private static string ProtocolKey(KmipAttributeEntry a)
        => string.Create(CultureInfo.InvariantCulture, $"{ProtocolPrefix}attr:{a.Name}#{a.Index}");

    private static TtlvItem RequireType(KmipAttributeEntry a, TtlvType type)
        => a.Value.Type == type ? a.Value : throw KmipException.InvalidField("An attribute value has the wrong type.");
}
