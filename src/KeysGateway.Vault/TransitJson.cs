using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core.Transit;

namespace KeysGateway.Vault;

/// <summary>
/// Reads fields of a Transit request body as leniently as Vault does: JSON <c>null</c> is the same as an absent field,
/// integers may be sent as decimal strings, and booleans as Vault's boolean strings.
/// </summary>
/// <remarks>
/// Each reader returns <see langword="false"/> only when the field is present with a value of the wrong kind; an absent
/// or <c>null</c> field gives <see langword="true"/> and a <see langword="null"/> value.
/// </remarks>
internal static class TransitJson
{
    /// <summary>Reads an integer: a JSON number without a fraction, or a decimal string.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The value, or <see langword="null"/> when absent, <c>null</c> or an empty string.</param>
    /// <returns><see langword="false"/> if the field holds something else.</returns>
    public static bool TryGetInt(JsonObject o, string name, out int? value)
    {
        ArgumentNullException.ThrowIfNull(o);
        value = null;
        JsonNode? node = o[name];
        switch (node?.GetValueKind())
        {
            case null or JsonValueKind.Null:
                return true;
            case JsonValueKind.Number when node.AsValue().TryGetValue(out int n):
                value = n;
                return true;
            case JsonValueKind.Number when node.AsValue().TryGetValue(out double d) && double.IsInteger(d) && d is >= int.MinValue and <= int.MaxValue:
                value = (int)d;
                return true;
            case JsonValueKind.String:
                string text = node.GetValue<string>();
                if (text.Length == 0)
                {
                    return true;
                }

                if (int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int parsed))
                {
                    value = parsed;
                    return true;
                }

                return false;
            default:
                return false;
        }
    }

    /// <summary>Reads a boolean: <c>true</c>, <c>false</c>, a number (non-zero is true) or one of Vault's boolean strings.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The value, or <see langword="null"/> when absent, <c>null</c> or an empty string.</param>
    /// <returns><see langword="false"/> if the field holds something else.</returns>
    public static bool TryGetBool(JsonObject o, string name, out bool? value)
    {
        ArgumentNullException.ThrowIfNull(o);
        value = null;
        JsonNode? node = o[name];
        switch (node?.GetValueKind())
        {
            case null or JsonValueKind.Null:
                return true;
            case JsonValueKind.True:
                value = true;
                return true;
            case JsonValueKind.False:
                value = false;
                return true;
            case JsonValueKind.Number when node.AsValue().TryGetValue(out double d):
                value = d != 0;
                return true;
            case JsonValueKind.String:
                // As Go's strconv.ParseBool.
                value = node.GetValue<string>() switch
                {
                    "" => null,
                    "1" or "t" or "T" or "true" or "TRUE" or "True" => true,
                    "0" or "f" or "F" or "false" or "FALSE" or "False" => false,
                    _ => (bool?)null,
                };
                return value is not null || node.GetValue<string>().Length == 0;
            default:
                return false;
        }
    }

    /// <summary>Reads a string.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The value, or <see langword="null"/> when absent or <c>null</c>.</param>
    /// <returns><see langword="false"/> if the field holds something other than a string.</returns>
    public static bool TryGetString(JsonObject o, string name, out string? value)
    {
        ArgumentNullException.ThrowIfNull(o);
        value = null;
        JsonNode? node = o[name];
        switch (node?.GetValueKind())
        {
            case null or JsonValueKind.Null:
                return true;
            case JsonValueKind.String:
                value = node.GetValue<string>();
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// Reads standard Base64 into key material that is zeroed when disposed, as Vault reads it (line breaks are skipped,
    /// other white space is an error). An empty string gives empty material.
    /// </summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The decoded bytes (the caller disposes them), or <see langword="null"/> when absent or <c>null</c>.</param>
    /// <param name="errorOffset">The offset of the first bad character, as Vault reports it; -1 when there is none.</param>
    /// <returns><see langword="false"/> if the field is not a string of valid Base64.</returns>
    public static bool TryGetBase64(JsonObject o, string name, out KeyMaterial? value, out int errorOffset)
    {
        value = null;
        errorOffset = -1;
        if (!TryGetString(o, name, out string? text))
        {
            return false;
        }

        if (text is null)
        {
            return true;
        }

        errorOffset = TransitBase64.FindError(text);
        if (errorOffset >= 0)
        {
            return false;
        }

        value = KeyMaterial.Create(TransitBase64.GetDecodedLength(text), destination => TransitBase64.Decode(text, destination));
        return true;
    }
}
