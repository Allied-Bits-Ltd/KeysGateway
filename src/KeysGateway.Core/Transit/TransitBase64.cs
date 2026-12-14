using System.Buffers;

namespace KeysGateway.Core.Transit;

/// <summary>
/// Standard Base64 (with padding) read exactly as Vault reads it: line breaks (<c>\r</c>, <c>\n</c>) are skipped anywhere,
/// any other character outside the alphabet is an error, the last group must be padded, and nothing but line breaks may
/// follow the padding. An error has the offset Vault reports in <c>illegal base64 data at input byte N</c>.
/// </summary>
public static class TransitBase64
{
    private const char Pad = '=';

    /// <summary>Finds the first error in a Base64 text, as Vault's decoder reports it.</summary>
    /// <param name="text">The text.</param>
    /// <returns>-1 when the text is valid; otherwise the offset of the error.</returns>
    public static int FindError(ReadOnlySpan<char> text)
    {
        int si = 0;
        while (true)
        {
            // One group of four characters; line breaks do not count.
            int j = 0;
            while (j < 4)
            {
                if (si == text.Length)
                {
                    // The end: fine between groups, an unpadded group otherwise.
                    return j == 0 ? -1 : si - j;
                }

                char c = text[si++];
                if (IsLineBreak(c))
                {
                    continue;
                }

                if (IsAlphabet(c))
                {
                    j++;
                    continue;
                }

                if (c != Pad || j < 2)
                {
                    return si - 1;
                }

                if (j == 2)
                {
                    // A second '=' must follow (line breaks between are skipped).
                    si = SkipLineBreaks(text, si);
                    if (si == text.Length)
                    {
                        return text.Length;
                    }

                    if (text[si] != Pad)
                    {
                        return si - 1;
                    }

                    si++;
                }

                // Only line breaks may follow the padding.
                si = SkipLineBreaks(text, si);
                return si < text.Length ? si : -1;
            }
        }
    }

    /// <summary>Decodes a Base64 text that Vault would accept.</summary>
    /// <param name="text">The text.</param>
    /// <param name="bytes">The decoded bytes, or an empty array.</param>
    /// <returns><see langword="false"/> when the text has an error (see <see cref="FindError"/>).</returns>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] bytes)
    {
        bytes = [];
        if (FindError(text) >= 0)
        {
            return false;
        }

        byte[] decoded = new byte[GetDecodedLength(text)];
        Decode(text, decoded);
        bytes = decoded;
        return true;
    }

    /// <summary>Returns the decoded length of a valid Base64 text.</summary>
    /// <param name="text">A text for which <see cref="FindError"/> returns -1.</param>
    /// <returns>The number of bytes it decodes to.</returns>
    public static int GetDecodedLength(ReadOnlySpan<char> text)
    {
        int characters = 0;
        int padding = 0;
        foreach (char c in text)
        {
            if (!IsLineBreak(c))
            {
                characters++;
                padding += c == Pad ? 1 : 0;
            }
        }

        return (characters / 4 * 3) - padding;
    }

    /// <summary>Decodes a valid Base64 text.</summary>
    /// <param name="text">A text for which <see cref="FindError"/> returns -1.</param>
    /// <param name="destination">Receives exactly <see cref="GetDecodedLength"/> bytes.</param>
    /// <exception cref="FormatException">The text is not valid.</exception>
    public static void Decode(ReadOnlySpan<char> text, Span<byte> destination)
    {
        if (text.IndexOfAny('\r', '\n') < 0)
        {
            DecodeCompact(text, destination);
            return;
        }

        // Without the line breaks; the copy may hold secret Base64, so it is cleared after use.
        char[] compact = ArrayPool<char>.Shared.Rent(text.Length);
        try
        {
            int length = 0;
            foreach (char c in text)
            {
                if (!IsLineBreak(c))
                {
                    compact[length++] = c;
                }
            }

            DecodeCompact(compact.AsSpan(0, length), destination);
        }
        finally
        {
            Array.Clear(compact);
            ArrayPool<char>.Shared.Return(compact);
        }
    }

    private static void DecodeCompact(ReadOnlySpan<char> text, Span<byte> destination)
    {
        if (!Convert.TryFromBase64Chars(text, destination, out int written) || written != destination.Length)
        {
            throw new FormatException();
        }
    }

    private static int SkipLineBreaks(ReadOnlySpan<char> text, int index)
    {
        while (index < text.Length && IsLineBreak(text[index]))
        {
            index++;
        }

        return index;
    }

    private static bool IsLineBreak(char c) => c is '\r' or '\n';

    private static bool IsAlphabet(char c) => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/';
}
