using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Vectors;

/// <summary>
/// Test-only converter from the KMIP XML encoding used by the OASIS test cases to <see cref="TtlvItem"/>.
/// </summary>
/// <remarks>
/// Names are resolved with the tables generated from the specifications (TestData/kmip-tables.json), so the
/// conversion also checks that every tag, enumeration value and mask bit used by OASIS exists in our tables.
/// Placeholders such as <c>$NOW</c> or <c>$UNIQUE_IDENTIFIER_0</c> are replaced by fixed sample values.
/// </remarks>
internal sealed class OasisXmlConverter
{
    private const long NowSeconds = 1_700_000_000;

    private static readonly Lazy<OasisXmlConverter> Shared = new(Load);

    private readonly Dictionary<string, uint> tags;
    private readonly Dictionary<string, Dictionary<string, uint>> enums;
    private readonly HashSet<string> masks;

    private OasisXmlConverter(Dictionary<string, uint> tags, Dictionary<string, Dictionary<string, uint>> enums, HashSet<string> masks)
    {
        this.tags = tags;
        this.enums = enums;
        this.masks = masks;
    }

    public static OasisXmlConverter Instance => Shared.Value;

    public static string Normalize(string name)
    {
        StringBuilder sb = new(name.Length);
        foreach (char c in name)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(char.ToUpperInvariant(c));
            }
        }

        return sb.ToString();
    }

    public TtlvItem Convert(XElement element) => Convert(element, null);

    private static OasisXmlConverter Load()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "TestData", "kmip-tables.json");
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
        Dictionary<string, uint> tags = new(StringComparer.Ordinal);
        foreach (JsonProperty p in doc.RootElement.GetProperty("tags").EnumerateObject())
        {
            tags[Normalize(p.Name)] = p.Value.GetUInt32();
        }

        Dictionary<string, Dictionary<string, uint>> enums = new(StringComparer.Ordinal);
        foreach (JsonProperty e in doc.RootElement.GetProperty("enums").EnumerateObject())
        {
            Dictionary<string, uint> values = new(StringComparer.Ordinal);
            foreach (JsonProperty v in e.Value.EnumerateObject())
            {
                foreach (string alias in Aliases(v.Name))
                {
                    values.TryAdd(alias, v.Value.GetUInt32());
                }
            }

            enums[Normalize(e.Name)] = values;
        }

        HashSet<string> masks = [.. doc.RootElement.GetProperty("masks").EnumerateArray().Select(m => Normalize(m.GetString()!))];
        return new OasisXmlConverter(tags, enums, masks);
    }

    /// <summary>
    /// The names under which the XML encoding may refer to a specification name: the name itself, the name without
    /// a parenthesized note ("Content Commitment (Non Repudiation)"), and names with a leading number moved to the
    /// end ("3DES" is written "DES3").
    /// </summary>
    private static IEnumerable<string> Aliases(string name)
    {
        string full = Normalize(name);
        yield return full;
        string withoutNote = Normalize(System.Text.RegularExpressions.Regex.Replace(name, @"\([^)]*\)", string.Empty, System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1)));
        yield return withoutNote;
        int digits = 0;
        while (digits < withoutNote.Length && char.IsAsciiDigit(withoutNote[digits]))
        {
            digits++;
        }

        if (digits > 0 && digits < withoutNote.Length)
        {
            yield return withoutNote[digits..] + withoutNote[..digits];
        }

        // The specification spells "Not Authorised"; the test cases spell "NotAuthorized".
        if (withoutNote.Contains("AUTHORISED", StringComparison.Ordinal))
        {
            yield return withoutNote.Replace("AUTHORISED", "AUTHORIZED", StringComparison.Ordinal);
        }
    }

    private static string RequiredValue(XElement element)
        => element.Attribute("value")?.Value ?? throw new FormatException($"<{element.Name.LocalName}> has no value.");

    private static long ParseLong(string value)
        => value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? long.Parse(value.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : long.Parse(value, NumberStyles.Integer, CultureInfo.InvariantCulture);

    private static long ParseDateTime(string value)
    {
        if (value.StartsWith("$NOW", StringComparison.Ordinal))
        {
            return NowSeconds + (value.Length > 4 ? long.Parse(value.AsSpan(4), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture) : 0);
        }

        if (value.StartsWith('$'))
        {
            return NowSeconds;
        }

        return value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? ParseLong(value)
            : DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal).ToUnixTimeSeconds();
    }

    private static byte[] ParseHex(string value)
    {
        if (value.StartsWith('$'))
        {
            return [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        }

        return System.Convert.FromHexString(value);
    }

    private KmipTag ResolveTag(XElement element)
    {
        string name = element.Name.LocalName;
        XAttribute? explicitTag = element.Attribute("tag");
        if (explicitTag is not null)
        {
            return (KmipTag)(uint)ParseLong(explicitTag.Value);
        }

        return tags.TryGetValue(Normalize(name), out uint value)
            ? (KmipTag)value
            : throw new FormatException($"Unknown tag name '{name}'.");
    }

    private TtlvItem Convert(XElement element, string? attributeName)
    {
        KmipTag tag = ResolveTag(element);
        string type = element.Attribute("type")?.Value ?? "Structure";
        string tagName = element.Name.LocalName;

        switch (type)
        {
            case "Structure":
            {
                List<TtlvItem> children = [];
                string? currentAttributeName = null;
                foreach (XElement child in element.Elements())
                {
                    if (child.Name.LocalName == "AttributeName")
                    {
                        currentAttributeName = child.Attribute("value")?.Value;
                    }

                    // KMIP 1.x: an Attribute Value is interpreted according to its sibling Attribute Name.
                    string? context = child.Name.LocalName == "AttributeValue" ? currentAttributeName : attributeName;
                    children.Add(Convert(child, context));
                }

                return TtlvItem.Structure(tag, children);
            }

            case "Integer":
                return TtlvItem.Integer(tag, ParseIntegerOrMask(RequiredValue(element), tagName, attributeName));
            case "LongInteger":
                return TtlvItem.LongInteger(tag, ParseLong(RequiredValue(element)));
            case "BigInteger":
                return TtlvItem.BigInteger(tag, new BigInteger(ParseHex(RequiredValue(element)), isUnsigned: false, isBigEndian: true));
            case "Enumeration":
                return TtlvItem.Enumeration(tag, ParseEnumeration(RequiredValue(element), tagName, attributeName));
            case "Boolean":
                return TtlvItem.Boolean(tag, RequiredValue(element) switch
                {
                    "true" or "1" => true,
                    "false" or "0" => false,
                    string other => throw new FormatException($"Invalid Boolean '{other}'."),
                });
            case "TextString":
                return TtlvItem.TextString(tag, element.Attribute("value")?.Value ?? string.Empty);
            case "ByteString":
                return TtlvItem.ByteString(tag, ParseHex(element.Attribute("value")?.Value ?? string.Empty));
            case "DateTime":
                return TtlvItem.DateTime(tag, ParseDateTime(RequiredValue(element)));
            case "DateTimeExtended":
                return TtlvItem.DateTimeExtended(tag, ParseDateTime(RequiredValue(element)) * 1_000_000);
            case "Interval":
                return TtlvItem.Interval(tag, checked((uint)ParseLong(RequiredValue(element))));
            default:
                throw new FormatException($"Unsupported XML type '{type}'.");
        }
    }

    private int ParseIntegerOrMask(string value, string tagName, string? attributeName)
    {
        if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || char.IsAsciiDigit(value[0]) || value[0] == '-')
        {
            return unchecked((int)ParseLong(value));
        }

        // Mask values are bit names separated by spaces or '|'.
        Dictionary<string, uint>? table = FindTable(tagName, attributeName, masksOnly: true);
        uint result = 0;
        foreach (string part in value.Split([' ', '|'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                result |= (uint)ParseLong(part);
                continue;
            }

            if (!TryLookup(table, part, masksOnly: true, out uint bit))
            {
                throw new FormatException($"Unknown mask bit '{part}' for {attributeName ?? tagName}.");
            }

            result |= bit;
        }

        return unchecked((int)result);
    }

    private uint ParseEnumeration(string value, string tagName, string? attributeName)
    {
        if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return (uint)ParseLong(value);
        }

        // KMIP 2.x Attribute Reference: the enumeration value is the tag of the referenced attribute.
        if (tagName == "AttributeReference")
        {
            return tags.TryGetValue(Normalize(value), out uint tagValue)
                ? tagValue
                : throw new FormatException($"Unknown attribute tag '{value}' in AttributeReference.");
        }

        // PKCS#11 function names and return codes are defined by the PKCS#11 specification, not by KMIP.
        if (Normalize(tagName).StartsWith("PKCS11", StringComparison.Ordinal))
        {
            throw new ExternalNameException($"'{value}' is a PKCS#11-defined name ({tagName}).");
        }

        Dictionary<string, uint>? table = FindTable(tagName, attributeName, masksOnly: false);
        return TryLookup(table, value, masksOnly: false, out uint result)
            ? result
            : throw new FormatException($"Unknown enumeration value '{value}' for {attributeName ?? tagName}.");
    }

    private Dictionary<string, uint>? FindTable(string tagName, string? attributeName, bool masksOnly)
    {
        string key = Normalize(tagName == "AttributeValue" && attributeName is not null ? attributeName : tagName);
        foreach (string candidate in new[] { key, key + "ENUMERATIONS", key.Replace("TYPE", string.Empty, StringComparison.Ordinal), key + "TYPE" })
        {
            if (enums.TryGetValue(candidate, out Dictionary<string, uint>? table) && masks.Contains(candidate) == masksOnly)
            {
                return table;
            }
        }

        return null;
    }

    private bool TryLookup(Dictionary<string, uint>? table, string name, bool masksOnly, out uint value)
    {
        string normalized = Normalize(name);
        if (table is not null)
        {
            return table.TryGetValue(normalized, out value);
        }

        // No table is associated with this tag: accept the name only if exactly one table of the right kind defines it.
        uint? found = null;
        foreach ((string tableName, Dictionary<string, uint> candidate) in enums)
        {
            if (masks.Contains(tableName) == masksOnly && candidate.TryGetValue(normalized, out uint v))
            {
                if (found is not null && found != v)
                {
                    value = 0;
                    return false;
                }

                found = v;
            }
        }

        value = found ?? 0;
        return found is not null;
    }
}
