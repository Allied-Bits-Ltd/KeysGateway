using System.Buffers;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Transit;

namespace KeysGateway.Vault;

/// <summary>
/// Reads fields of a Transit request body as leniently as Vault does: JSON <c>null</c> is the same as an absent field,
/// integers may be sent as decimal strings, and booleans as Vault's boolean strings.
/// </summary>
/// <remarks>
/// <para>
/// The body is a <see cref="JsonDocument"/> over the zeroed buffer it was read into. Base64 values (plaintext, context)
/// are decoded from that buffer into key material without a string copy; an escaped value is unescaped into a buffer
/// that is cleared after use.
/// </para>
/// <para>
/// Each reader returns <see langword="false"/> only when the field is present with a value of the wrong kind; an absent
/// or <c>null</c> field gives <see langword="true"/> and a <see langword="null"/> value. The object must have no
/// duplicated field names (see <see cref="FindDuplicateName"/>).
/// </para>
/// </remarks>
internal static class TransitJson
{
    /// <summary>Reads an integer: a JSON number without a fraction, or a decimal string.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The value, or <see langword="null"/> when absent, <c>null</c> or an empty string.</param>
    /// <returns><see langword="false"/> if the field holds something else.</returns>
    public static bool TryGetInt(JsonElement o, string name, out int? value)
    {
        value = null;
        if (!TryGetField(o, name, out JsonElement e))
        {
            return true;
        }

        switch (e.ValueKind)
        {
            case JsonValueKind.Number when e.TryGetInt32(out int n):
                value = n;
                return true;
            case JsonValueKind.Number when e.TryGetDouble(out double d) && double.IsInteger(d) && d is >= int.MinValue and <= int.MaxValue:
                value = (int)d;
                return true;
            case JsonValueKind.String:
                string text = e.GetString()!;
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
    public static bool TryGetBool(JsonElement o, string name, out bool? value)
    {
        value = null;
        if (!TryGetField(o, name, out JsonElement e))
        {
            return true;
        }

        switch (e.ValueKind)
        {
            case JsonValueKind.True:
                value = true;
                return true;
            case JsonValueKind.False:
                value = false;
                return true;
            case JsonValueKind.Number when e.TryGetDouble(out double d):
                value = d != 0;
                return true;
            case JsonValueKind.String:
                // As Go's strconv.ParseBool.
                string text = e.GetString()!;
                value = text switch
                {
                    "1" or "t" or "T" or "true" or "TRUE" or "True" => true,
                    "0" or "f" or "F" or "false" or "FALSE" or "False" => false,
                    _ => (bool?)null,
                };
                return value is not null || text.Length == 0;
            default:
                return false;
        }
    }

    /// <summary>Reads a string. Not for secret values: the result is a string that cannot be zeroed.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The value, or <see langword="null"/> when absent or <c>null</c>.</param>
    /// <returns><see langword="false"/> if the field holds something other than a string.</returns>
    public static bool TryGetString(JsonElement o, string name, out string? value)
    {
        value = null;
        if (!TryGetField(o, name, out JsonElement e))
        {
            return true;
        }

        if (e.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = e.GetString();
        return true;
    }

    /// <summary>Tells whether a field holds a non-empty string, without copying the string.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="present">Whether the field is a non-empty string.</param>
    /// <returns><see langword="false"/> if the field holds something other than a string or <c>null</c>.</returns>
    public static bool TryHasText(JsonElement o, string name, out bool present)
    {
        present = false;
        if (!TryGetField(o, name, out JsonElement e))
        {
            return true;
        }

        if (e.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        present = !e.ValueEquals(ReadOnlySpan<byte>.Empty);
        return true;
    }

    /// <summary>The length of a string field in UTF-16 characters, without copying the string; 0 for anything else.</summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <returns>The length.</returns>
    public static long TextLength(JsonElement o, string name)
    {
        if (!TryGetField(o, name, out JsonElement e) || e.ValueKind != JsonValueKind.String)
        {
            return 0;
        }

        byte[]? unescaped = null;
        try
        {
            return Encoding.UTF8.GetCharCount(Utf8Value(e, ref unescaped));
        }
        finally
        {
            Release(unescaped);
        }
    }

    /// <summary>
    /// Reads standard Base64 into key material that is zeroed when disposed, as Vault reads it (line breaks are skipped,
    /// other white space is an error). An empty string gives empty material. No string copy of the value is made.
    /// </summary>
    /// <param name="o">The JSON object.</param>
    /// <param name="name">The field name.</param>
    /// <param name="value">The decoded bytes (the caller disposes them), or <see langword="null"/> when absent or <c>null</c>.</param>
    /// <param name="errorOffset">The offset of the first bad character, as Vault reports it; -1 when there is none.</param>
    /// <returns><see langword="false"/> if the field is not a string of valid Base64.</returns>
    public static bool TryGetBase64(JsonElement o, string name, out KeyMaterial? value, out int errorOffset)
    {
        value = null;
        errorOffset = -1;
        if (!TryGetField(o, name, out JsonElement e))
        {
            return true;
        }

        if (e.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        byte[]? unescaped = null;
        char[]? chars = null;
        int length = 0;
        try
        {
            ReadOnlySpan<byte> utf8 = Utf8Value(e, ref unescaped);
            length = utf8.Length;
            chars = ArrayPool<char>.Shared.Rent(Math.Max(1, length));

            // Valid Base64 is ASCII. Widening each byte to a character keeps the offset of the first byte that is not
            // Base64, which is the byte offset Vault reports (Go decodes the UTF-8 bytes).
            for (int i = 0; i < length; i++)
            {
                chars[i] = (char)utf8[i];
            }

            char[] text = chars;
            int textLength = length;
            errorOffset = TransitBase64.FindError(text.AsSpan(0, textLength));
            if (errorOffset >= 0)
            {
                return false;
            }

            value = KeyMaterial.Create(TransitBase64.GetDecodedLength(text.AsSpan(0, textLength)), destination => TransitBase64.Decode(text.AsSpan(0, textLength), destination));
            return true;
        }
        finally
        {
            Release(unescaped);
            if (chars is not null)
            {
                Array.Clear(chars, 0, length);
                ArrayPool<char>.Shared.Return(chars);
            }
        }
    }

    /// <summary>
    /// Finds a field name that occurs twice in an object. Vault would use the last value; the gateway refuses the request
    /// instead, as it always has.
    /// </summary>
    /// <param name="o">The JSON object.</param>
    /// <returns>The first duplicated name, or <see langword="null"/>.</returns>
    public static string? FindDuplicateName(JsonElement o)
    {
        if (o.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        HashSet<string>? seen = null;
        foreach (JsonProperty property in o.EnumerateObject())
        {
            seen ??= new HashSet<string>(StringComparer.Ordinal);
            if (!seen.Add(property.Name))
            {
                return property.Name;
            }
        }

        return null;
    }

    // A field that is present and not null.
    private static bool TryGetField(JsonElement o, string name, out JsonElement value)
        => o.TryGetProperty(name, out value) && value.ValueKind != JsonValueKind.Null;

    // The unescaped UTF-8 bytes of a string value: a view of the zeroed body buffer, or, for an escaped value, a rented
    // buffer that the caller clears and returns with Release.
    private static ReadOnlySpan<byte> Utf8Value(JsonElement e, ref byte[]? unescaped)
    {
        ReadOnlySpan<byte> raw = JsonMarshal.GetRawUtf8Value(e); // with its quotes
        ReadOnlySpan<byte> inner = raw[1..^1];
        if (!inner.Contains((byte)'\\'))
        {
            return inner;
        }

        unescaped = ArrayPool<byte>.Shared.Rent(inner.Length);
        Utf8JsonReader reader = new(raw);
        reader.Read();
        int written = reader.CopyString(unescaped);
        return unescaped.AsSpan(0, written);
    }

    private static void Release(byte[]? rented)
    {
        if (rented is not null)
        {
            Array.Clear(rented);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
