using System.Numerics;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Ttlv;

/// <summary>
/// The encoding examples of KMIP 1.4 section 9.1.2, byte for byte. All examples use tag 0x420020.
/// </summary>
public sealed class TtlvSpecExampleTests
{
    private const KmipTag Tag = (KmipTag)0x420020;

    private static readonly Dictionary<string, string> ExampleHex = new(StringComparer.Ordinal)
    {
        { "Integer 8", "42 00 20 | 02 | 00 00 00 04 | 00 00 00 08 00 00 00 00" },
        { "Long Integer 123456789000000000", "42 00 20 | 03 | 00 00 00 08 | 01 B6 9B 4B A5 74 92 00" },
        { "Big Integer 1234567890000000000000000000", "42 00 20 | 04 | 00 00 00 10 | 00 00 00 00 03 FD 35 EB 6B C2 DF 46 18 08 00 00" },
        { "Enumeration 255", "42 00 20 | 05 | 00 00 00 04 | 00 00 00 FF 00 00 00 00" },
        { "Boolean true", "42 00 20 | 06 | 00 00 00 08 | 00 00 00 00 00 00 00 01" },
        { "Text String Hello World", "42 00 20 | 07 | 00 00 00 0B | 48 65 6C 6C 6F 20 57 6F 72 6C 64 00 00 00 00 00" },
        { "Byte String 010203", "42 00 20 | 08 | 00 00 00 03 | 01 02 03 00 00 00 00 00" },
        { "Date-Time 2008-03-14T11:56:40Z", "42 00 20 | 09 | 00 00 00 08 | 00 00 00 00 47 DA 67 F8" },
        { "Interval 10 days", "42 00 20 | 0A | 00 00 00 04 | 00 0D 2F 00 00 00 00 00" },
        {
            "Structure",
            "42 00 20 | 01 | 00 00 00 20 | 42 00 04 | 05 | 00 00 00 04 | 00 00 00 FE 00 00 00 00 | 42 00 05 | 02 | 00 00 00 04 | 00 00 00 FF 00 00 00 00"
        },
    };

    public static TheoryData<string, string> Examples()
    {
        TheoryData<string, string> data = [];
        foreach ((string name, string hex) in ExampleHex)
        {
            data.Add(name, hex);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Examples))]
    public void Encodes_specification_example(string name, string hex)
    {
        TtlvItem item = Build(name);
        Assert.Equal(Hex(hex), TtlvWriter.Encode(item));
    }

    [Theory]
    [MemberData(nameof(Examples))]
    public void Decodes_specification_example(string name, string hex)
    {
        TtlvItem decoded = TtlvReader.Read(Hex(hex));
        Assert.True(Build(name).ContentEquals(decoded));
    }

    [Fact]
    public void Decoded_values_match_examples()
    {
        Assert.Equal(8, TtlvReader.Read(Hex(GetHex("Integer 8"))).IntegerValue);
        Assert.Equal(123456789000000000L, TtlvReader.Read(Hex(GetHex("Long Integer 123456789000000000"))).LongIntegerValue);
        Assert.Equal(
            BigInteger.Parse("1234567890000000000000000000", System.Globalization.CultureInfo.InvariantCulture),
            TtlvReader.Read(Hex(GetHex("Big Integer 1234567890000000000000000000"))).BigIntegerValue);
        Assert.Equal("Hello World", TtlvReader.Read(Hex(GetHex("Text String Hello World"))).TextValue);
        Assert.Equal(
            new DateTimeOffset(2008, 3, 14, 11, 56, 40, TimeSpan.Zero),
            TtlvReader.Read(Hex(GetHex("Date-Time 2008-03-14T11:56:40Z"))).DateTimeValue);
        Assert.Equal(864000u, TtlvReader.Read(Hex(GetHex("Interval 10 days"))).IntervalValue);
    }

    [Theory]
    [InlineData("-1", "FFFFFFFFFFFFFFFF")]
    [InlineData("0", "0000000000000000")]
    [InlineData("255", "00000000000000FF")]
    [InlineData("-129", "FFFFFFFFFFFFFF7F")]
    [InlineData("18446744073709551615", "0000000000000000FFFFFFFFFFFFFFFF")]
    public void Big_integers_are_sign_extended_to_multiples_of_8_bytes(string value, string expectedHex)
    {
        TtlvItem item = TtlvItem.BigInteger(Tag, BigInteger.Parse(value, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(Convert.FromHexString(PadToMultipleOf16(expectedHex)), item.BigIntegerBytes.ToArray());
        Assert.Equal(BigInteger.Parse(value, System.Globalization.CultureInfo.InvariantCulture), item.BigIntegerValue);
    }

    internal static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", string.Empty, StringComparison.Ordinal).Replace("|", string.Empty, StringComparison.Ordinal));

    private static string PadToMultipleOf16(string hex)
    {
        int padded = (hex.Length + 15) / 16 * 16;
        return hex.PadLeft(padded, hex[0] is 'F' ? 'F' : '0');
    }

    private static string GetHex(string name) => ExampleHex[name];

    private static TtlvItem Build(string name) => name switch
    {
        "Integer 8" => TtlvItem.Integer(Tag, 8),
        "Long Integer 123456789000000000" => TtlvItem.LongInteger(Tag, 123456789000000000L),
        "Big Integer 1234567890000000000000000000" => TtlvItem.BigIntegerFromEncoding(
            Tag, Convert.FromHexString("0000000003FD35EB6BC2DF4618080000")),
        "Enumeration 255" => TtlvItem.Enumeration(Tag, 255u),
        "Boolean true" => TtlvItem.Boolean(Tag, true),
        "Text String Hello World" => TtlvItem.TextString(Tag, "Hello World"),
        "Byte String 010203" => TtlvItem.ByteString(Tag, [1, 2, 3]),
        "Date-Time 2008-03-14T11:56:40Z" => TtlvItem.DateTime(Tag, new DateTimeOffset(2008, 3, 14, 11, 56, 40, TimeSpan.Zero)),
        "Interval 10 days" => TtlvItem.Interval(Tag, 864000u),
        "Structure" => TtlvItem.Structure(
            Tag,
            TtlvItem.Enumeration((KmipTag)0x420004, 254u),
            TtlvItem.Integer((KmipTag)0x420005, 255)),
        _ => throw new ArgumentException(name),
    };
}
