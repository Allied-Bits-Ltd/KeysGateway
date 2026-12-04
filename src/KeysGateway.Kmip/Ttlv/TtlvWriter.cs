using System.Buffers.Binary;
using System.Text;

using KeysGateway.Kmip.Translations;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Encodes TTLV items into binary form (KMIP 1.4 section 9.1; KMIP 2.x section 10).
/// </summary>
public static class TtlvWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Encodes an item into a new array.
    /// </summary>
    /// <param name="item">The item.</param>
    /// <returns>The encoding.</returns>
    public static byte[] Encode(TtlvItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        byte[] buffer = new byte[item.EncodedLength];
        int written = Write(item, buffer);
        System.Diagnostics.Debug.Assert(written == buffer.Length, KmipMessages.TtlvEncodedLengthMismatch.CurrentValue);
        return buffer;
    }

    /// <summary>
    /// Encodes an item into the destination span.
    /// </summary>
    /// <param name="item">The item.</param>
    /// <param name="destination">The destination. It must be at least <see cref="TtlvItem.EncodedLength"/> bytes long.</param>
    /// <returns>The number of bytes written.</returns>
    public static int Write(TtlvItem item, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(item);
        int total = item.EncodedLength;
        if (destination.Length < total)
        {
            throw new ArgumentException(KmipMessages.TtlvDestinationTooSmall.CurrentValue, nameof(destination));
        }

        destination = destination[..total];
        uint tag = (uint)item.Tag;
        destination[0] = (byte)(tag >> 16);
        destination[1] = (byte)(tag >> 8);
        destination[2] = (byte)tag;
        destination[3] = (byte)item.Type;
        int valueLength = item.ValueLength;
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), (uint)valueLength);
        Span<byte> value = destination[8..];

        switch (item.Type)
        {
            case TtlvType.Structure:
                int offset = 0;
                foreach (TtlvItem child in item.Children)
                {
                    offset += Write(child, value[offset..]);
                }

                break;
            case TtlvType.Integer:
            case TtlvType.Enumeration:
            case TtlvType.Interval:
                BinaryPrimitives.WriteUInt32BigEndian(value, unchecked((uint)item.Scalar));
                value[4..8].Clear();
                break;
            case TtlvType.LongInteger:
            case TtlvType.Boolean:
            case TtlvType.DateTime:
            case TtlvType.DateTimeExtended:
                BinaryPrimitives.WriteInt64BigEndian(value, item.Scalar);
                break;
            case TtlvType.BigInteger:
            case TtlvType.ByteString:
                byte[] bytes = (byte[])item.Reference!;
                bytes.CopyTo(value);
                value[bytes.Length..].Clear();
                break;
            case TtlvType.TextString:
                int count = StrictUtf8.GetBytes((string)item.Reference!, value);
                value[count..].Clear();
                break;
            default:
                throw new InvalidOperationException(KmipMessages.TtlvUnknownType.CurrentValue);
        }

        return total;
    }
}
