using System.Text.Json;

namespace KeysGateway.Vault;

/// <summary>
/// Writes secret data from a parsed request body (a <see cref="JsonDocument"/> over a zeroed buffer) straight into a
/// zeroed output buffer, compact and with duplicate names resolved (the last one wins, as Go's JSON decoder in Vault
/// does). Unlike <c>JsonNode</c>, which copies every value into a managed string that cannot be zeroed, this copies
/// only property names into strings; values are written from the document's buffer without a managed string copy.
/// </summary>
internal static class CanonicalJson
{
    /// <summary>Writes a value compactly, with duplicate names in objects resolved (the last one wins).</summary>
    /// <param name="writer">The writer.</param>
    /// <param name="value">The value.</param>
    public static void Write(Utf8JsonWriter writer, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach ((string name, JsonElement property) in Properties(value))
                {
                    writer.WritePropertyName(name);
                    Write(writer, property);
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement item in value.EnumerateArray())
                {
                    Write(writer, item);
                }

                writer.WriteEndArray();
                break;
            default:
                value.WriteTo(writer);
                break;
        }
    }

    /// <summary>
    /// Writes the result of a JSON merge patch (RFC 7396) of <paramref name="target"/> with <paramref name="patch"/>:
    /// a null in the patch removes the member, an object merges, anything else replaces. Members of the target keep
    /// their order; new members follow in the patch's order.
    /// </summary>
    /// <param name="writer">The writer.</param>
    /// <param name="target">The current value, or <see langword="null"/> for none.</param>
    /// <param name="patch">The patch.</param>
    public static void WriteMerged(Utf8JsonWriter writer, JsonElement? target, JsonElement patch)
    {
        if (patch.ValueKind != JsonValueKind.Object)
        {
            Write(writer, patch);
            return;
        }

        List<(string Name, JsonElement Value)> changes = Properties(patch);
        Dictionary<string, JsonElement> byName = changes.ToDictionary(c => c.Name, c => c.Value, StringComparer.Ordinal);
        HashSet<string> written = new(StringComparer.Ordinal);
        writer.WriteStartObject();
        if (target is { ValueKind: JsonValueKind.Object } current)
        {
            foreach ((string name, JsonElement value) in Properties(current))
            {
                written.Add(name);
                if (!byName.TryGetValue(name, out JsonElement change))
                {
                    writer.WritePropertyName(name);
                    Write(writer, value);
                }
                else if (change.ValueKind != JsonValueKind.Null)
                {
                    writer.WritePropertyName(name);
                    WriteMerged(writer, value, change);
                }
            }
        }

        foreach ((string name, JsonElement change) in changes)
        {
            if (change.ValueKind != JsonValueKind.Null && !written.Contains(name))
            {
                writer.WritePropertyName(name);
                WriteMerged(writer, null, change);
            }
        }

        writer.WriteEndObject();
    }

    // The members of an object, each name once: the last occurrence wins and keeps its position.
    private static List<(string Name, JsonElement Value)> Properties(JsonElement value)
    {
        List<(string Name, JsonElement Value)> all = [.. value.EnumerateObject().Select(p => (p.Name, p.Value))];
        Dictionary<string, int> last = new(StringComparer.Ordinal);
        for (int i = 0; i < all.Count; i++)
        {
            last[all[i].Name] = i;
        }

        return last.Count == all.Count ? all : [.. all.Where((p, i) => last[p.Name] == i)];
    }
}
