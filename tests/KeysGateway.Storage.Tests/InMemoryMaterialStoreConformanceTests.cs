using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage.Sqlite;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Storage.Tests;

public sealed class InMemoryMaterialStoreConformanceTests : MaterialStoreConformanceTests
{
    protected override Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
        => Task.FromResult<IMaterialStore>(new InMemoryMaterialStore());
}
