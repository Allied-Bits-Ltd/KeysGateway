namespace KeysGateway.Core.Tests;

public sealed class IdentifierTests
{
    [Fact]
    public void New_object_ids_are_26_base32_characters_and_parse_back()
    {
        ObjectId id = ObjectId.New();
        Assert.Equal(26, id.Value.Length);
        Assert.Matches("^[a-z2-7]{26}$", id.Value);
        Assert.True(ObjectId.TryParse(id.Value, out ObjectId parsed));
        Assert.Equal(id, parsed);
    }

    [Fact]
    public void Object_ids_are_unique()
    {
        HashSet<ObjectId> ids = [.. Enumerable.Range(0, 10000).Select(_ => ObjectId.New())];
        Assert.Equal(10000, ids.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZ")] // uppercase
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaa1")] // '1' is not in the alphabet
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaab")] // last character has non-zero unused bits
    [InlineData("../../etc/passwd/aaaaaaaaa")]
    public void Invalid_object_ids_are_rejected(string? value)
    {
        Assert.False(ObjectId.TryParse(value, out _));
        Assert.False(MaterialRecordId.TryParse(value, out _));
    }

    [Fact]
    public void Known_encoding_of_all_zero_and_all_ones()
    {
        Assert.Equal(new string('a', 26), RandomId.Encode(new byte[16]));
        Assert.True(ObjectId.TryParse(new string('a', 26), out _));
        string ones = RandomId.Encode(Enumerable.Repeat((byte)0xFF, 16).ToArray());
        Assert.Equal(new string('7', 25) + "4", ones);
        Assert.True(ObjectId.TryParse(ones, out _));
    }

    [Theory]
    [InlineData("pg-a")]
    [InlineData("a")]
    [InlineData("tenant-01")]
    public void Valid_namespace_ids(string value)
    {
        Assert.True(NamespaceId.TryParse(value, out NamespaceId id));
        Assert.Equal(value, id.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1abc")]
    [InlineData("-abc")]
    [InlineData("Abc")]
    [InlineData("a_b")]
    [InlineData("a/b")]
    [InlineData("a.b")]
    public void Invalid_namespace_ids(string? value)
    {
        Assert.False(NamespaceId.TryParse(value, out _));
    }

    [Fact]
    public void Namespace_id_length_is_limited()
    {
        Assert.True(NamespaceId.TryParse(new string('a', 63), out _));
        Assert.False(NamespaceId.TryParse(new string('a', 64), out _));
    }
}
