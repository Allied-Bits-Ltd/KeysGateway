using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Ttlv;

public sealed class TtlvItemTests
{
    [Fact]
    public void To_string_redacts_byte_strings_text_and_big_integers()
    {
        TtlvItem item = TtlvItem.Structure(
            KmipTag.KeyValue,
            TtlvItem.ByteString(KmipTag.KeyMaterial, "SECRETKEYBYTES"u8),
            TtlvItem.TextString(KmipTag.Password, "hunter2"),
            TtlvItem.BigInteger(KmipTag.PrivateExponent, 123456789));
        string text = item.ToString();
        Assert.DoesNotContain("SECRET", text, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString("SECRETKEYBYTES"u8), text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("123456789", text, StringComparison.Ordinal);
        Assert.Contains("redacted", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Clear_sensitive_data_zeroes_decoded_key_material()
    {
        byte[] encoded = TtlvWriter.Encode(TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, [1, 2, 3, 4])));
        TtlvItem decoded = TtlvReader.Read(encoded);
        ReadOnlyMemory<byte> material = decoded.Children[0].ByteStringValue;
        decoded.ClearSensitiveData();
        Assert.All(material.ToArray(), b => Assert.Equal(0, b));
    }

    [Fact]
    public void Accessor_for_wrong_type_throws()
    {
        TtlvItem item = TtlvItem.Integer(KmipTag.BatchCount, 1);
        TtlvWrongTypeException text = Assert.Throws<TtlvWrongTypeException>(() => item.TextValue);
        Assert.IsAssignableFrom<InvalidOperationException>(text);
        Assert.Equal((KmipTag.BatchCount, TtlvType.Integer, TtlvType.TextString), (text.Tag, text.Actual, text.Expected));
        Assert.Throws<TtlvWrongTypeException>(() => item.EnumerationValue);
    }

    [Fact]
    public void Tags_must_fit_in_24_bits()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TtlvItem.Integer((KmipTag)0x1000000, 1));
    }

    [Fact]
    public void Text_with_unpaired_surrogate_is_rejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => TtlvItem.TextString(KmipTag.Name, "\uD800"));
    }

    [Fact]
    public void Find_returns_first_matching_child()
    {
        TtlvItem item = TtlvItem.Structure(
            KmipTag.RequestHeader,
            TtlvItem.Integer(KmipTag.BatchCount, 1),
            TtlvItem.Integer(KmipTag.MaximumResponseSize, 2),
            TtlvItem.Integer(KmipTag.BatchCount, 3));
        Assert.Equal(1, item.Find(KmipTag.BatchCount)!.IntegerValue);
        Assert.Equal([1, 3], item.FindAll(KmipTag.BatchCount).Select(c => c.IntegerValue));
        Assert.Null(item.Find(KmipTag.Operation));
    }

    [Fact]
    public void Multibyte_text_lengths_are_utf8_byte_counts()
    {
        TtlvItem item = TtlvItem.TextString(KmipTag.NameValue, "ключ-🔑");
        byte[] encoded = TtlvWriter.Encode(item);
        Assert.Equal(System.Text.Encoding.UTF8.GetByteCount("ключ-🔑"), System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(encoded.AsSpan(4)));
        Assert.Equal("ключ-🔑", TtlvReader.Read(encoded).TextValue);
    }
}
