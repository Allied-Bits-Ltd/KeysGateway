using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

public sealed class StorageContractValidationTests
{
    private static readonly MetaPartition Partition = new(NamespaceId.Parse("pg-a"));

    [Theory]
    [InlineData("obj:abc")]
    [InlineData("name:3f2a:g1")]
    [InlineData("kv:secret_mount=x:g2")]
    public void Valid_metadata_keys(string key)
    {
        Assert.Equal(key, new MetaKey(Partition, key).Key);
    }

    [Theory]
    [InlineData("")]
    [InlineData("../obj")]
    [InlineData("obj/abc")]
    [InlineData("obj\abc")]
    [InlineData("obj abc")]
    [InlineData("obj\0abc")]
    [InlineData("obj*")]
    public void Invalid_metadata_keys_are_rejected(string key)
    {
        Assert.Throws<ArgumentException>(() => new MetaKey(Partition, key));
    }

    [Fact]
    public void Metadata_keys_are_length_limited()
    {
        _ = new MetaKey(Partition, new string('a', MetaKey.MaxLength));
        Assert.Throws<ArgumentException>(() => new MetaKey(Partition, new string('a', MetaKey.MaxLength + 1)));
    }

    [Fact]
    public void Default_identifiers_are_rejected_by_partitions_and_keys()
    {
        Assert.True(default(NamespaceId).IsDefault);
        Assert.Throws<InvalidOperationException>(() => default(NamespaceId).Value);
        Assert.Throws<InvalidOperationException>(() => default(ObjectId).Value);
        Assert.Throws<ArgumentException>(() => new MetaPartition(default));
        Assert.Throws<ArgumentException>(() => new MaterialPartition(default));
        Assert.Throws<ArgumentException>(() => new MetaKey(default, "obj:x"));
    }

    [Fact]
    public void Filters_and_pages_are_validated()
    {
        _ = new MetaFilter(string.Empty, new Dictionary<string, string>());
        Assert.Throws<ArgumentException>(() => new MetaFilter("../", new Dictionary<string, string>()));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MetaPage(null, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MetaPage(null, MetaPage.MaxLimit + 1));
        Assert.Throws<ArgumentException>(() => new MetaPage("a/b", 10));
        Assert.Throws<ArgumentOutOfRangeException>(() => DeletionMode.Window(-1));
    }

    [Theory]
    [InlineData("a-")]
    [InlineData("xn--x")]
    public void Namespace_ids_reject_trailing_and_double_hyphens(string value)
    {
        Assert.False(NamespaceId.TryParse(value, out _));
    }
}
