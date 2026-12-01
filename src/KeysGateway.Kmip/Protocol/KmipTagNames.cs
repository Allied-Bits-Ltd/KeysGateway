using System.Text;

namespace KeysGateway.Kmip.Protocol;

/// <summary>
/// Lookups between KMIP tags and their specification names (KMIP 1.x attribute names such as "Cryptographic Algorithm").
/// </summary>
public static partial class KmipTagNames
{
    private static readonly Dictionary<string, KmipTag> ByNormalizedName = BuildReverse();

    /// <summary>Returns the specification name of a tag, or <see langword="null"/> if it is not a specification tag.</summary>
    /// <param name="tag">The tag.</param>
    /// <returns>The name.</returns>
    public static string? GetName(KmipTag tag) => Names.TryGetValue(tag, out string? name) ? name : null;

    /// <summary>Finds the tag for a specification name, ignoring case, spaces and punctuation.</summary>
    /// <param name="name">The name, for example "Cryptographic Algorithm".</param>
    /// <param name="tag">The tag.</param>
    /// <returns><see langword="true"/> if found.</returns>
    public static bool TryGetTag(string name, out KmipTag tag)
    {
        ArgumentNullException.ThrowIfNull(name);
        return ByNormalizedName.TryGetValue(Normalize(name), out tag);
    }

    private static Dictionary<string, KmipTag> BuildReverse()
    {
        Dictionary<string, KmipTag> map = new(StringComparer.Ordinal);
        foreach ((KmipTag tag, string name) in Names)
        {
            map.TryAdd(Normalize(name), tag);
        }

        return map;
    }

    private static string Normalize(string name)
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
}
