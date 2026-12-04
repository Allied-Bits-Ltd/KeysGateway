using System.Globalization;
using System.Text;

using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Builds a one-line, bounded description of a TTLV tree for Trace logging: tag names, types, enumeration names and
/// numeric values, and the lengths of text strings, byte strings and big integers. It never contains the value of a
/// text string, byte string or big integer, and structures that hold key material or credentials
/// (Key Block, Key Value, Key Material, Credential Value, Secret Data, Opaque Object, Nonce) show only their length.
/// </summary>
internal static class TtlvSummary
{
    /// <summary>The deepest level described; deeper structures show only their length.</summary>
    public const int MaxDepth = 12;

    /// <summary>The most items described; the rest are counted.</summary>
    public const int MaxItems = 400;

    private static readonly HashSet<KmipTag> Redacted =
    [
        KmipTag.KeyBlock, KmipTag.KeyValue, KmipTag.KeyMaterial, KmipTag.CredentialValue, KmipTag.SecretData,
        KmipTag.OpaqueObject, KmipTag.Nonce,
    ];

    private static readonly Dictionary<KmipTag, Type> EnumerationTypes = new()
    {
        [KmipTag.Operation] = typeof(KmipOperation),
        [KmipTag.ObjectType] = typeof(KmipObjectType),
        [KmipTag.ResultStatus] = typeof(KmipResultStatus),
        [KmipTag.ResultReason] = typeof(KmipResultReason),
        [KmipTag.CryptographicAlgorithm] = typeof(KmipCryptographicAlgorithm),
        [KmipTag.KeyFormatType] = typeof(KmipKeyFormatType),
        [KmipTag.CredentialType] = typeof(KmipCredentialType),
        [KmipTag.QueryFunction] = typeof(KmipQueryFunction),
        [KmipTag.RevocationReasonCode] = typeof(KmipRevocationReasonCode),
        [KmipTag.BatchErrorContinuationOption] = typeof(KmipBatchErrorContinuationOption),
        [KmipTag.NameType] = typeof(KmipNameType),
        [KmipTag.State] = typeof(KmipState),
        [KmipTag.KeyWrapType] = typeof(KmipKeyWrapType),
        [KmipTag.SecretDataType] = typeof(KmipSecretDataType),
        [KmipTag.KeyCompressionType] = typeof(KmipKeyCompressionType),
        [KmipTag.AttributeReference] = typeof(KmipTag),
    };

    /// <summary>Describes an item and its descendants.</summary>
    /// <param name="item">The item.</param>
    /// <returns>The description.</returns>
    public static string Describe(TtlvItem item)
    {
        StringBuilder sb = new();
        int count = 0;
        Append(sb, item, 1, ref count);
        if (count > MaxItems)
        {
            sb.Append(CultureInfo.InvariantCulture, $" (+{count - MaxItems})");
        }

        return sb.ToString();
    }

    /// <summary>Returns the name of a tag, or its hexadecimal value if it is not a specification tag.</summary>
    /// <param name="tag">The tag.</param>
    /// <returns>The name.</returns>
    public static string TagName(KmipTag tag) => Enum.IsDefined(tag) ? tag.ToString() : string.Create(CultureInfo.InvariantCulture, $"0x{(uint)tag:X6}");

    private static void Append(StringBuilder sb, TtlvItem item, int depth, ref int count)
    {
        if (++count > MaxItems)
        {
            CountRest(item, ref count);
            return;
        }

        if (sb.Length > 0 && sb[^1] != '{')
        {
            sb.Append(' ');
        }

        sb.Append(TagName(item.Tag)).Append(':').Append(item.Type);
        switch (item.Type)
        {
            case TtlvType.Structure when Redacted.Contains(item.Tag) || depth >= MaxDepth:
                sb.Append(CultureInfo.InvariantCulture, $"[{item.ValueLength}]");
                break;
            case TtlvType.Structure:
                sb.Append('{');
                foreach (TtlvItem child in item.Children)
                {
                    Append(sb, child, depth + 1, ref count);
                }

                sb.Append('}');
                break;
            case TtlvType.TextString:
            case TtlvType.ByteString:
            case TtlvType.BigInteger:
                sb.Append(CultureInfo.InvariantCulture, $"[{item.ValueLength}]");
                break;
            case TtlvType.Enumeration:
                sb.Append('=').Append(EnumerationName(item.Tag, item.EnumerationValue));
                break;
            case TtlvType.Boolean:
                sb.Append('=').Append(item.BooleanValue ? "true" : "false");
                break;
            case TtlvType.Interval:
                sb.Append('=').Append(item.IntervalValue.ToString(CultureInfo.InvariantCulture));
                break;
            default:
                sb.Append('=').Append(item.Scalar.ToString(CultureInfo.InvariantCulture));
                break;
        }
    }

    private static void CountRest(TtlvItem item, ref int count)
    {
        foreach (TtlvItem child in item.Children)
        {
            count++;
            CountRest(child, ref count);
        }
    }

    private static string EnumerationName(KmipTag tag, uint value)
    {
        if (EnumerationTypes.TryGetValue(tag, out Type? type) && Enum.GetName(type, value) is { } name)
        {
            // The generated enumerations also name zero "None"; prefer the specification's name (Success = 0).
            if (value != 0)
            {
                return name;
            }

            return Enum.GetNames(type).FirstOrDefault(n => !string.Equals(n, nameof(KmipResultStatus.None), StringComparison.Ordinal)
                && Convert.ToUInt32(Enum.Parse(type, n), CultureInfo.InvariantCulture) == 0) ?? name;
        }

        return string.Create(CultureInfo.InvariantCulture, $"0x{value:X8}");
    }
}
