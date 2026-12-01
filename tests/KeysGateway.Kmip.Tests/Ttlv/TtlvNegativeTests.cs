using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Ttlv;

/// <summary>
/// Malformed and hostile inputs must be rejected with <see cref="TtlvFormatException"/> and the right reason.
/// </summary>
public sealed class TtlvNegativeTests
{
    [Theory]
    [InlineData("", TtlvErrorCode.Truncated)]
    [InlineData("420020 02 00000004", TtlvErrorCode.Truncated)] // header only
    [InlineData("420020 02 00000004 00000008", TtlvErrorCode.Truncated)] // padding missing
    [InlineData("420020 02 00000004 00000008 00000000 00", TtlvErrorCode.TrailingData)]
    [InlineData("420020 02 00000008 00000008 00000000", TtlvErrorCode.InvalidLength)] // Integer must have length 4
    [InlineData("420020 03 00000004 00000008 00000000", TtlvErrorCode.InvalidLength)] // Long Integer must have length 8
    [InlineData("420020 06 00000008 0000000000000002", TtlvErrorCode.InvalidBoolean)]
    [InlineData("420020 06 00000008 FFFFFFFFFFFFFFFF", TtlvErrorCode.InvalidBoolean)]
    [InlineData("420020 02 00000004 00000008 00000001", TtlvErrorCode.NonZeroPadding)]
    [InlineData("420020 07 00000001 41 01000000000000", TtlvErrorCode.NonZeroPadding)]
    [InlineData("420020 07 00000002 C328 000000000000", TtlvErrorCode.InvalidUtf8)] // invalid UTF-8 sequence
    [InlineData("420020 07 00000003 EDA080 0000000000", TtlvErrorCode.InvalidUtf8)] // encoded surrogate
    [InlineData("420020 04 00000000", TtlvErrorCode.InvalidLength)] // empty Big Integer
    [InlineData("420020 04 00000004 00000001 00000000", TtlvErrorCode.InvalidLength)] // Big Integer not a multiple of 8
    [InlineData("420020 0C 00000008 0000000000000000", TtlvErrorCode.UnknownType)]
    [InlineData("420020 00 00000008 0000000000000000", TtlvErrorCode.UnknownType)]
    [InlineData("430020 02 00000004 00000008 00000000", TtlvErrorCode.InvalidTag)]
    [InlineData("000020 02 00000004 00000008 00000000", TtlvErrorCode.InvalidTag)]
    [InlineData("420020 01 00000004 00000000", TtlvErrorCode.InvalidLength)] // structure length not a multiple of 8
    [InlineData("420020 01 00000018 420021 02 00000004 00000008 00000000", TtlvErrorCode.Truncated)] // structure longer than input
    [InlineData("420020 07 FFFFFFFF 00000000", TtlvErrorCode.Truncated)] // huge length is not allocated
    [InlineData("420020 01 FFFFFFF8", TtlvErrorCode.Truncated)]
    public void Rejects_malformed_input(string hex, TtlvErrorCode expected)
    {
        byte[] input = Convert.FromHexString(hex.Replace(" ", string.Empty, StringComparison.Ordinal));
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input));
        Assert.Equal(expected, ex.ErrorCode);
    }

    [Fact]
    public void Child_cannot_run_past_its_parent()
    {
        // The outer structure declares 16 bytes, but its child declares a 16-byte text string (needs 24 bytes).
        byte[] input = Convert.FromHexString("420020010000001042002107000000104142434445464748" + "4142434445464748");
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input));
        Assert.Equal(TtlvErrorCode.Truncated, ex.ErrorCode);
    }

    [Fact]
    public void Rejects_messages_over_the_size_limit()
    {
        byte[] input = TtlvWriter.Encode(TtlvItem.ByteString(KmipTag.KeyMaterial, new byte[2000]));
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(
            () => TtlvReader.Read(input, new TtlvReaderOptions { MaxMessageSize = 1024 }));
        Assert.Equal(TtlvErrorCode.MessageTooLarge, ex.ErrorCode);
    }

    [Fact]
    public void Rejects_nesting_deeper_than_the_limit()
    {
        TtlvItem item = TtlvItem.Integer(KmipTag.BatchCount, 1);
        for (int i = 0; i < 10; i++)
        {
            item = TtlvItem.Structure(KmipTag.BatchItem, item);
        }

        byte[] input = TtlvWriter.Encode(item);
        _ = TtlvReader.Read(input, new TtlvReaderOptions { MaxDepth = 10 });
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input, new TtlvReaderOptions { MaxDepth = 9 }));
        Assert.Equal(TtlvErrorCode.TooDeep, ex.ErrorCode);
    }

    [Fact]
    public void Rejects_more_items_than_the_limit()
    {
        TtlvItem item = TtlvItem.Structure(KmipTag.RequestMessage, Enumerable.Range(0, 100).Select(i => TtlvItem.Integer(KmipTag.BatchCount, i)));
        byte[] input = TtlvWriter.Encode(item);
        _ = TtlvReader.Read(input, new TtlvReaderOptions { MaxItems = 101 });
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input, new TtlvReaderOptions { MaxItems = 100 }));
        Assert.Equal(TtlvErrorCode.TooManyItems, ex.ErrorCode);
    }

    [Fact]
    public void Lenient_padding_option_accepts_nonzero_padding()
    {
        byte[] input = Convert.FromHexString("4200200200000004000000080000FFFF");
        Assert.Equal(8, TtlvReader.Read(input, new TtlvReaderOptions { RequireZeroPadding = false }).IntegerValue);
    }

    [Fact]
    public void Date_time_extended_can_be_disabled()
    {
        byte[] input = TtlvWriter.Encode(TtlvItem.DateTimeExtended(KmipTag.ActivationDate, 1));
        _ = TtlvReader.Read(input);
        Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input, new TtlvReaderOptions { AllowDateTimeExtended = false }));
    }

    [Fact]
    public void Read_message_requires_a_structure()
    {
        byte[] input = TtlvWriter.Encode(TtlvItem.Integer(KmipTag.BatchCount, 1));
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.ReadMessage(input));
        Assert.Equal(TtlvErrorCode.NotAStructure, ex.ErrorCode);
    }

    [Fact]
    public void Error_messages_never_contain_values()
    {
        byte[] secret = "TOPSECRET"u8.ToArray();
        byte[] input = [.. TtlvWriter.Encode(TtlvItem.ByteString(KmipTag.KeyMaterial, secret)), 0x00];
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.Read(input));
        Assert.DoesNotContain("TOPSECRET", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToHexString(secret), ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
