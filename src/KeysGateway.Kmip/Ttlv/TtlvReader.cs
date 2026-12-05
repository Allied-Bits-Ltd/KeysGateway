using System.Buffers.Binary;
using System.Text;

using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Decodes binary TTLV (KMIP 1.4 section 9.1; KMIP 2.x section 10).
/// </summary>
/// <remarks>
/// The decoder is strict and bounded for untrusted input: it checks every length against the remaining input
/// before allocating, enforces maximum size, depth and item count, requires canonical Booleans (0 or 1) and,
/// by default, zero padding, validates UTF-8, and rejects trailing bytes.
/// </remarks>
public static class TtlvReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Decodes exactly one top-level item that must occupy the whole input.
    /// </summary>
    /// <param name="input">The encoded message.</param>
    /// <param name="options">Limits and strictness settings, or <see langword="null"/> for <see cref="TtlvReaderOptions.Default"/>.</param>
    /// <returns>The decoded item.</returns>
    /// <exception cref="TtlvFormatException">The input is malformed or exceeds a limit.</exception>
    public static TtlvItem Read(ReadOnlySpan<byte> input, TtlvReaderOptions? options = null)
    {
        options ??= TtlvReaderOptions.Default;
        if (input.Length > options.MaxMessageSize)
        {
            throw new TtlvFormatException(TtlvErrorCode.MessageTooLarge, 0);
        }

        State state = new(options);
        int position = 0;
        TtlvItem item = ReadItem(input, ref position, 0, 1, ref state);
        if (position != input.Length)
        {
            throw new TtlvFormatException(TtlvErrorCode.TrailingData, position);
        }

        return item;
    }

    /// <summary>
    /// Decodes a top-level message, which must be a structure.
    /// </summary>
    /// <param name="input">The encoded message.</param>
    /// <param name="options">Limits and strictness settings, or <see langword="null"/> for <see cref="TtlvReaderOptions.Default"/>.</param>
    /// <returns>The decoded structure.</returns>
    /// <exception cref="TtlvFormatException">The input is malformed, exceeds a limit, or is not a structure.</exception>
    public static TtlvItem ReadMessage(ReadOnlySpan<byte> input, TtlvReaderOptions? options = null)
    {
        if (input.Length >= 4 && input[3] != (byte)TtlvType.Structure)
        {
            throw new TtlvFormatException(TtlvErrorCode.NotAStructure, 3);
        }

        return Read(input, options);
    }

    private static TtlvItem ReadItem(ReadOnlySpan<byte> input, ref int position, int baseOffset, int depth, ref State state)
    {
        int start = position;
        long absolute = (long)baseOffset + start;
        if (input.Length - position < 8)
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, absolute);
        }

        uint tagValue = ((uint)input[position] << 16) | ((uint)input[position + 1] << 8) | input[position + 2];
        try
        {
            return ReadItemAfterTag(input, ref position, baseOffset, depth, tagValue, absolute, ref state);
        }
        catch (TtlvFormatException ex) when (ex.Tag is null)
        {
            // The innermost item being decoded, for diagnostics (no values).
            ex.Tag = (KmipTag)tagValue;
            throw;
        }
    }

    private static TtlvItem ReadItemAfterTag(ReadOnlySpan<byte> input, ref int position, int baseOffset, int depth, uint tagValue, long absolute, ref State state)
    {
        if (state.Options.RequireValidTagPrefix && input[position] != 0x42 && input[position] != 0x54)
        {
            throw new TtlvFormatException(TtlvErrorCode.InvalidTag, absolute);
        }

        TtlvType type = (TtlvType)input[position + 3];
        uint length = BinaryPrimitives.ReadUInt32BigEndian(input.Slice(position + 4, 4));
        position += 8;

        if (++state.ItemCount > state.Options.MaxItems)
        {
            throw new TtlvFormatException(TtlvErrorCode.TooManyItems, absolute);
        }

        KmipTag tag = (KmipTag)tagValue;
        int remaining = input.Length - position;

        switch (type)
        {
            case TtlvType.Structure:
                return ReadStructure(input, ref position, baseOffset, depth, length, tag, absolute, ref state);

            case TtlvType.Integer:
            case TtlvType.Enumeration:
            case TtlvType.Interval:
            {
                ReadOnlySpan<byte> value = TakeFixed(input, ref position, length, 4, absolute, state.Options);
                uint raw = BinaryPrimitives.ReadUInt32BigEndian(value);
                return type switch
                {
                    TtlvType.Integer => TtlvItem.Integer(tag, unchecked((int)raw)),
                    TtlvType.Enumeration => TtlvItem.Enumeration(tag, raw),
                    _ => TtlvItem.Interval(tag, raw),
                };
            }

            case TtlvType.LongInteger:
            case TtlvType.DateTime:
            case TtlvType.DateTimeExtended:
            {
                if (type == TtlvType.DateTimeExtended && !state.Options.AllowDateTimeExtended)
                {
                    throw new TtlvFormatException(TtlvErrorCode.UnknownType, absolute);
                }

                ReadOnlySpan<byte> value = TakeFixed(input, ref position, length, 8, absolute, state.Options);
                long raw = BinaryPrimitives.ReadInt64BigEndian(value);
                return type switch
                {
                    TtlvType.LongInteger => TtlvItem.LongInteger(tag, raw),
                    TtlvType.DateTime => TtlvItem.DateTime(tag, raw),
                    _ => TtlvItem.DateTimeExtended(tag, raw),
                };
            }

            case TtlvType.Boolean:
            {
                ReadOnlySpan<byte> value = TakeFixed(input, ref position, length, 8, absolute, state.Options);
                ulong raw = BinaryPrimitives.ReadUInt64BigEndian(value);
                if (raw > 1)
                {
                    throw new TtlvFormatException(TtlvErrorCode.InvalidBoolean, absolute + 8);
                }

                return TtlvItem.Boolean(tag, raw == 1);
            }

            case TtlvType.BigInteger:
            {
                if (length == 0 || length % 8 != 0 || length > remaining)
                {
                    throw new TtlvFormatException(length > remaining ? TtlvErrorCode.Truncated : TtlvErrorCode.InvalidLength, absolute + 4);
                }

                ReadOnlySpan<byte> value = input.Slice(position, (int)length);
                position += (int)length;
                return TtlvItem.BigIntegerFromEncoding(tag, value);
            }

            case TtlvType.TextString:
            case TtlvType.ByteString:
            {
                ReadOnlySpan<byte> value = TakeVariable(input, ref position, length, absolute, state.Options);
                if (type == TtlvType.ByteString)
                {
                    return TtlvItem.ByteString(tag, value);
                }

                string text;
                try
                {
                    text = StrictUtf8.GetString(value);
                }
                catch (DecoderFallbackException)
                {
                    throw new TtlvFormatException(TtlvErrorCode.InvalidUtf8, absolute + 8);
                }

                return TtlvItem.TextString(tag, text);
            }

            default:
                throw new TtlvFormatException(TtlvErrorCode.UnknownType, absolute + 3);
        }
    }

    private static TtlvItem ReadStructure(
        ReadOnlySpan<byte> input, ref int position, int baseOffset, int depth, uint length, KmipTag tag, long absolute, ref State state)
    {
        if (depth > state.Options.MaxDepth)
        {
            throw new TtlvFormatException(TtlvErrorCode.TooDeep, absolute);
        }

        if (length > (uint)(input.Length - position))
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, absolute + 4);
        }

        if (length % 8 != 0)
        {
            throw new TtlvFormatException(TtlvErrorCode.InvalidLength, absolute + 4);
        }

        // Children are decoded from a slice, so a child can never run past the end of its parent.
        ReadOnlySpan<byte> body = input.Slice(position, (int)length);
        int bodyOffset = baseOffset + position;
        List<TtlvItem> children = [];
        int childPosition = 0;
        while (childPosition < body.Length)
        {
            children.Add(ReadItem(body, ref childPosition, bodyOffset, depth + 1, ref state));
        }

        position += (int)length;
        return TtlvItem.Structure(tag, children);
    }

    private static ReadOnlySpan<byte> TakeFixed(
        ReadOnlySpan<byte> input, ref int position, uint length, int expected, long absolute, TtlvReaderOptions options)
    {
        if (length != (uint)expected)
        {
            throw new TtlvFormatException(TtlvErrorCode.InvalidLength, absolute + 4);
        }

        return TakeVariable(input, ref position, length, absolute, options);
    }

    private static ReadOnlySpan<byte> TakeVariable(
        ReadOnlySpan<byte> input, ref int position, uint length, long absolute, TtlvReaderOptions options)
    {
        int remaining = input.Length - position;
        if (length > (uint)remaining)
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, absolute + 4);
        }

        int padded = TtlvItem.PaddedLength((int)length);
        if (padded > remaining)
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, absolute + 8 + length);
        }

        ReadOnlySpan<byte> value = input.Slice(position, (int)length);
        if (options.RequireZeroPadding && input.Slice(position + (int)length, padded - (int)length).ContainsAnyExcept((byte)0))
        {
            throw new TtlvFormatException(TtlvErrorCode.NonZeroPadding, absolute + 8 + length);
        }

        position += padded;
        return value;
    }

    private struct State
    {
        public State(TtlvReaderOptions options)
        {
            Options = options;
            ItemCount = 0;
        }

        public TtlvReaderOptions Options { get; }

        public int ItemCount { get; set; }
    }
}
