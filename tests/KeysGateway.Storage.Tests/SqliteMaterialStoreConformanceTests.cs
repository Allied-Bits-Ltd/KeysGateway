using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage.Sqlite;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Storage.Tests;

public sealed class SqliteMaterialStoreConformanceTests : MaterialStoreConformanceTests
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-conf-" + Guid.NewGuid().ToString("N"));

    protected override async Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(dir);
        return await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = Path.Combine(dir, "material.db") }, cancellationToken);
    }

    protected override ValueTask DisposeResourcesAsync()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }

        return ValueTask.CompletedTask;
    }
}
