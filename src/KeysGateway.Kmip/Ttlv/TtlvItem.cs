using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;

// Factory names follow the KMIP item type names.
#pragma warning disable CA1720

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// An immutable TTLV item: a tag, a type and a value (KMIP 1.4 section 9.1; KMIP 2.x section 10).
/// </summary>
/// <remarks>
/// <para>Factories copy byte strings and big integers; accessors return the item's own buffer without copying.
/// Because byte strings may contain key material, call <see cref="ClearSensitiveData"/> once a decoded message has been
/// processed. Text strings (for example KMIP credential passwords) are .NET strings and cannot be zeroed.</para>
/// <para><see cref="ToString"/> never prints byte-string, big-integer or text-string values.</para>
/// </remarks>
public sealed class TtlvItem
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly IReadOnlyList<TtlvItem> NoChildren = [];

    private readonly long scalar;
    private readonly object? reference;
    private int encodedLength = -1;

    private TtlvItem(KmipTag tag, TtlvType type, long scalar, object? reference)
    {
        if ((uint)tag > 0xFFFFFF)
        {
            throw new ArgumentOutOfRangeException(nameof(tag), KmipMessages.TtlvTagOutOfRange.CurrentValue);
        }

        Tag = tag;
        Type = type;
        this.scalar = scalar;
        this.reference = reference;
    }

    /// <summary>Gets the tag.</summary>
    public KmipTag Tag { get; }

    /// <summary>Gets the item type.</summary>
    public TtlvType Type { get; }

    /// <summary>Gets the children of a structure, or an empty list for primitive items.</summary>
    public IReadOnlyList<TtlvItem> Children => Type == TtlvType.Structure ? (IReadOnlyList<TtlvItem>)reference! : NoChildren;

    /// <summary>Gets the value of an Integer item.</summary>
    public int IntegerValue => Type == TtlvType.Integer ? (int)scalar : throw WrongType(TtlvType.Integer);

    /// <summary>Gets the value of a Long Integer item.</summary>
    public long LongIntegerValue => Type == TtlvType.LongInteger ? scalar : throw WrongType(TtlvType.LongInteger);

    /// <summary>Gets the value of an Enumeration item.</summary>
    public uint EnumerationValue => Type == TtlvType.Enumeration ? (uint)scalar : throw WrongType(TtlvType.Enumeration);

    /// <summary>Gets the value of a Boolean item.</summary>
    public bool BooleanValue => Type == TtlvType.Boolean ? scalar != 0 : throw WrongType(TtlvType.Boolean);

    /// <summary>Gets the value of a Text String item.</summary>
    public string TextValue => Type == TtlvType.TextString ? (string)reference! : throw WrongType(TtlvType.TextString);

    /// <summary>Gets the value of a Byte String item (not copied).</summary>
    public ReadOnlyMemory<byte> ByteStringValue => Type == TtlvType.ByteString ? (byte[])reference! : throw WrongType(TtlvType.ByteString);

    /// <summary>Gets the encoded bytes of a Big Integer item: big-endian two's complement, a multiple of 8 bytes (not copied).</summary>
    public ReadOnlyMemory<byte> BigIntegerBytes => Type == TtlvType.BigInteger ? (byte[])reference! : throw WrongType(TtlvType.BigInteger);

    /// <summary>Gets the value of a Big Integer item.</summary>
    public BigInteger BigIntegerValue => new(BigIntegerBytes.Span, isUnsigned: false, isBigEndian: true);

    /// <summary>Gets the value of a Date-Time item in POSIX seconds.</summary>
    public long DateTimeSeconds => Type == TtlvType.DateTime ? scalar : throw WrongType(TtlvType.DateTime);

    /// <summary>Gets the value of a Date-Time item.</summary>
    /// <exception cref="InvalidOperationException">The value is outside the range of <see cref="DateTimeOffset"/>.
    /// Use <see cref="TryGetDateTime"/> for untrusted input.</exception>
    public DateTimeOffset DateTimeValue => TryGetDateTime(out DateTimeOffset value)
        ? value
        : throw new InvalidOperationException(KmipMessages.TtlvDateTimeOutOfRange.Filled(Tag.ToString()));

    /// <summary>Gets the value of an Interval item in seconds.</summary>
    public uint IntervalValue => Type == TtlvType.Interval ? (uint)scalar : throw WrongType(TtlvType.Interval);

    /// <summary>Gets the value of a Date-Time Extended item in POSIX microseconds.</summary>
    public long DateTimeExtendedMicroseconds => Type == TtlvType.DateTimeExtended ? scalar : throw WrongType(TtlvType.DateTimeExtended);

    /// <summary>Gets the total encoded length of this item, including its 8-byte header and padding.</summary>
    public int EncodedLength
    {
        get
        {
            if (encodedLength < 0)
            {
                encodedLength = checked(8 + PaddedLength(ValueLength));
            }

            return encodedLength;
        }
    }

    /// <summary>Gets the unpadded length of the value, as written in the length field.</summary>
    internal int ValueLength => Type switch
    {
        TtlvType.Structure => SumChildren((IReadOnlyList<TtlvItem>)reference!),
        TtlvType.Integer or TtlvType.Enumeration or TtlvType.Interval => 4,
        TtlvType.LongInteger or TtlvType.Boolean or TtlvType.DateTime or TtlvType.DateTimeExtended => 8,
        TtlvType.BigInteger or TtlvType.ByteString => ((byte[])reference!).Length,
        TtlvType.TextString => StrictUtf8.GetByteCount((string)reference!),
        _ => throw new InvalidOperationException(KmipMessages.TtlvUnknownType.CurrentValue),
    };

    /// <summary>Gets the raw scalar value (internal use by the codec).</summary>
    internal long Scalar => scalar;

    /// <summary>Gets the reference value (internal use by the codec).</summary>
    internal object? Reference => reference;

    /// <summary>Creates a structure.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="children">The children, in order.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Structure(KmipTag tag, IEnumerable<TtlvItem> children)
    {
        ArgumentNullException.ThrowIfNull(children);
        TtlvItem[] list = [.. children];
        foreach (TtlvItem child in list)
        {
            if (child is null)
            {
                throw new ArgumentException(KmipMessages.TtlvStructureNullItem.CurrentValue, nameof(children));
            }
        }

        return new TtlvItem(tag, TtlvType.Structure, 0, Array.AsReadOnly(list));
    }

    /// <summary>Creates a structure.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="children">The children, in order.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Structure(KmipTag tag, params TtlvItem[] children) => Structure(tag, (IEnumerable<TtlvItem>)children);

    /// <summary>Creates an Integer item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Integer(KmipTag tag, int value) => new(tag, TtlvType.Integer, value, null);

    /// <summary>Creates a Long Integer item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem LongInteger(KmipTag tag, long value) => new(tag, TtlvType.LongInteger, value, null);

    /// <summary>Creates a Big Integer item from its value, using the shortest encoding that is a multiple of 8 bytes.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem BigInteger(KmipTag tag, BigInteger value)
    {
        byte[] raw = value.ToByteArray(isUnsigned: false, isBigEndian: true);
        int padded = PaddedLength(raw.Length);
        byte[] encoded = new byte[padded];
        if (value.Sign < 0)
        {
            encoded.AsSpan(0, padded - raw.Length).Fill(0xFF);
        }

        raw.CopyTo(encoded, padded - raw.Length);
        return new TtlvItem(tag, TtlvType.BigInteger, 0, encoded);
    }

    /// <summary>Creates a Big Integer item from its exact encoding (big-endian two's complement, a multiple of 8 bytes).</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="encoded">The encoded value. It is copied.</param>
    /// <returns>The item.</returns>
    public static TtlvItem BigIntegerFromEncoding(KmipTag tag, ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length == 0 || encoded.Length % 8 != 0)
        {
            throw new ArgumentException(KmipMessages.TtlvBigIntegerLength.CurrentValue, nameof(encoded));
        }

        return new TtlvItem(tag, TtlvType.BigInteger, 0, encoded.ToArray());
    }

    /// <summary>Creates an Enumeration item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Enumeration(KmipTag tag, uint value) => new(tag, TtlvType.Enumeration, value, null);

    /// <summary>Creates an Enumeration item from a generated KMIP enumeration value.</summary>
    /// <typeparam name="TEnum">The enumeration type.</typeparam>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Enumeration<TEnum>(KmipTag tag, TEnum value)
        where TEnum : struct, Enum
        => new(tag, TtlvType.Enumeration, Convert.ToUInt32(value, CultureInfo.InvariantCulture), null);

    /// <summary>Creates a Boolean item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Boolean(KmipTag tag, bool value) => new(tag, TtlvType.Boolean, value ? 1 : 0, null);

    /// <summary>Creates a Text String item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem TextString(KmipTag tag, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        _ = StrictUtf8.GetByteCount(value); // rejects unpaired surrogates
        return new TtlvItem(tag, TtlvType.TextString, 0, value);
    }

    /// <summary>Creates a Byte String item. The value is copied.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The item.</returns>
    public static TtlvItem ByteString(KmipTag tag, ReadOnlySpan<byte> value) => new(tag, TtlvType.ByteString, 0, value.ToArray());

    /// <summary>Creates a Date-Time item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value. Sub-second precision is truncated.</param>
    /// <returns>The item.</returns>
    public static TtlvItem DateTime(KmipTag tag, DateTimeOffset value) => new(tag, TtlvType.DateTime, value.ToUnixTimeSeconds(), null);

    /// <summary>Creates a Date-Time item from POSIX seconds.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="posixSeconds">The value in seconds since 1970-01-01T00:00:00Z.</param>
    /// <returns>The item.</returns>
    public static TtlvItem DateTime(KmipTag tag, long posixSeconds) => new(tag, TtlvType.DateTime, posixSeconds, null);

    /// <summary>Creates an Interval item.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="seconds">The interval in seconds.</param>
    /// <returns>The item.</returns>
    public static TtlvItem Interval(KmipTag tag, uint seconds) => new(tag, TtlvType.Interval, seconds, null);

    /// <summary>Creates a Date-Time Extended item (KMIP 2.0 and later).</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="posixMicroseconds">The value in microseconds since 1970-01-01T00:00:00Z.</param>
    /// <returns>The item.</returns>
    public static TtlvItem DateTimeExtended(KmipTag tag, long posixMicroseconds) => new(tag, TtlvType.DateTimeExtended, posixMicroseconds, null);

    /// <summary>
    /// Gets the value of a Date-Time item if it is within the range of <see cref="DateTimeOffset"/> (years 1 to 9999).
    /// Decoded values come from the network and may be out of range.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns><see langword="true"/> if the value is in range.</returns>
    public bool TryGetDateTime(out DateTimeOffset value)
    {
        long seconds = DateTimeSeconds;
        if (seconds < DateTimeOffset.MinValue.ToUnixTimeSeconds() || seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            value = default;
            return false;
        }

        value = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }

    /// <summary>Returns a copy of this item with a different tag and the same type and value.</summary>
    /// <param name="tag">The new tag.</param>
    /// <returns>The retagged item.</returns>
    public TtlvItem WithTag(KmipTag tag) => tag == Tag ? this : new TtlvItem(tag, Type, scalar, reference);

    /// <summary>Returns the first child with the given tag, or <see langword="null"/>.</summary>
    /// <param name="tag">The tag to look for.</param>
    /// <returns>The child, or <see langword="null"/>.</returns>
    public TtlvItem? Find(KmipTag tag)
    {
        foreach (TtlvItem child in Children)
        {
            if (child.Tag == tag)
            {
                return child;
            }
        }

        return null;
    }

    /// <summary>Returns all children with the given tag, in order.</summary>
    /// <param name="tag">The tag to look for.</param>
    /// <returns>The children.</returns>
    public IEnumerable<TtlvItem> FindAll(KmipTag tag) => Children.Where(c => c.Tag == tag);

    /// <summary>
    /// Compares two items structurally: tag, type, value and children. Byte strings are compared in constant time.
    /// </summary>
    /// <param name="other">The other item.</param>
    /// <returns><see langword="true"/> if the items are identical.</returns>
    public bool ContentEquals(TtlvItem? other)
    {
        if (other is null || other.Tag != Tag || other.Type != Type)
        {
            return false;
        }

        switch (Type)
        {
            case TtlvType.Structure:
                IReadOnlyList<TtlvItem> a = Children, b = other.Children;
                if (a.Count != b.Count)
                {
                    return false;
                }

                for (int i = 0; i < a.Count; i++)
                {
                    if (!a[i].ContentEquals(b[i]))
                    {
                        return false;
                    }
                }

                return true;
            case TtlvType.TextString:
                return string.Equals((string)reference!, (string)other.reference!, StringComparison.Ordinal);
            case TtlvType.ByteString:
            case TtlvType.BigInteger:
                byte[] x = (byte[])reference!, y = (byte[])other.reference!;
                return x.Length == y.Length && CryptographicOperations.FixedTimeEquals(x, y);
            default:
                return scalar == other.scalar;
        }
    }

    /// <summary>
    /// Zeroes every byte string and big integer in this item and its descendants.
    /// The item must not be used afterwards.
    /// </summary>
    public void ClearSensitiveData()
    {
        switch (Type)
        {
            case TtlvType.Structure:
                foreach (TtlvItem child in Children)
                {
                    child.ClearSensitiveData();
                }

                break;
            case TtlvType.ByteString:
            case TtlvType.BigInteger:
                CryptographicOperations.ZeroMemory((byte[])reference!);
                break;
            default:
                break;
        }
    }

    /// <summary>
    /// Returns a redacted, human-readable representation. Byte strings, big integers and text strings show only their length.
    /// </summary>
    /// <returns>The representation.</returns>
    public override string ToString()
    {
        StringBuilder sb = new();
        Append(sb, 0);
        return sb.ToString();
    }

    internal static int PaddedLength(int length) => checked((length + 7) & ~7);

    private static int SumChildren(IReadOnlyList<TtlvItem> children)
    {
        int total = 0;
        foreach (TtlvItem child in children)
        {
            total = checked(total + child.EncodedLength);
        }

        return total;
    }

    private TtlvWrongTypeException WrongType(TtlvType expected)
        => new(KmipMessages.TtlvItemWrongType.Filled(Tag.ToString(), Type.ToString(), expected.ToString()), Tag, Type, expected);

    private void Append(StringBuilder sb, int indent)
    {
        sb.Append(' ', indent * 2).Append(Tag).Append(" (").Append(Type).Append(')');
        switch (Type)
        {
            case TtlvType.Structure:
                sb.AppendLine();
                foreach (TtlvItem child in Children)
                {
                    child.Append(sb, indent + 1);
                }

                return;
            case TtlvType.TextString:
            case TtlvType.ByteString:
            case TtlvType.BigInteger:
                sb.Append(CultureInfo.InvariantCulture, $": <{ValueLength} bytes redacted>"); // fixed text: TTLV dump format for diagnostics, not a message
                break;
            case TtlvType.Boolean:
                sb.Append(": ").Append(scalar != 0 ? "true" : "false");
                break;
            case TtlvType.Enumeration:
            case TtlvType.Interval:
                sb.Append(CultureInfo.InvariantCulture, $": 0x{(uint)scalar:X8}");
                break;
            default:
                sb.Append(": ").Append(scalar.ToString(CultureInfo.InvariantCulture));
                break;
        }

        sb.AppendLine();
    }
}
