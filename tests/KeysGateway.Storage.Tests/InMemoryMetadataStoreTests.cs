using KeysGateway.Core.Storage.InMemory;

namespace KeysGateway.Storage.Tests;

public sealed class InMemoryMetadataStoreTests : MetadataStoreContractTests
{
    [Fact]
    public void Capabilities_are_not_production_grade()
    {
        Assert.Equal(new MetadataStoreCapabilities("in-memory", MultiWriter: false, IsProductionGrade: false), Store.Capabilities);
    }

    protected override ValueTask<IMetadataStore> CreateStoreAsync() => ValueTask.FromResult<IMetadataStore>(new InMemoryMetadataStore());
}
