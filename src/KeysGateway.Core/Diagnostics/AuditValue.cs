using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// Formats one value of an audit line so that the line cannot be forged or inflated by the values a client chooses:
/// a Vault path may contain spaces and <c>=</c>, and a KMIP identifier any character.
/// </summary>
/// <remarks>
/// A value made only of visible ASCII characters other than <c>"</c>, <c>\</c> and <c>=</c> is written as it is. Any
/// other value is written in double quotes, with <c>"</c> and <c>\</c> escaped by a backslash and every character that is
/// not visible ASCII as <c>\xNN</c> (below U+0100) or <c>\uNNNN</c>. A value longer than <see cref="MaxLength"/>
/// characters is cut, and the length and a short SHA-256 of the whole value are appended, so that two long values
/// can still be told apart.
/// </remarks>
public static class AuditValue
{
    /// <summary>The longest value written in full.</summary>
    public const int MaxLength = 256;

    private const int KeptWhenCut = 200;

    /// <summary>Formats a value.</summary>
    /// <param name="value">The value, or <see langword="null"/>.</param>
    /// <returns>The value as it appears in the audit line.</returns>
    public static string Format(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "\"\"";
        }

        string text = value;
        string suffix = string.Empty;
        if (value.Length > MaxLength)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
            text = value[..KeptWhenCut];
            suffix = string.Create(CultureInfo.InvariantCulture, $"...(length {value.Length}, sha256 {Convert.ToHexStringLower(hash.AsSpan(0, 8))})"); // fixed text: machine-readable audit field
        }

        if (suffix.Length == 0 && text.All(IsPlain))
        {
            return text;
        }

        StringBuilder sb = new(text.Length + suffix.Length + 8);
        sb.Append('"');
        foreach (char c in text)
        {
            if (c is '"' or '\\')
            {
                sb.Append('\\').Append(c);
            }
            else if (c is >= ' ' and <= '~')
            {
                sb.Append(c);
            }
            else if (c < 'Ā')
            {
                sb.Append(CultureInfo.InvariantCulture, $"\\x{(int)c:x2}");
            }
            else
            {
                sb.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}");
            }
        }

        sb.Append(suffix).Append('"');
        return sb.ToString();
    }

    private static bool IsPlain(char c) => c is > ' ' and <= '~' and not ('"' or '\\' or '=');
}
