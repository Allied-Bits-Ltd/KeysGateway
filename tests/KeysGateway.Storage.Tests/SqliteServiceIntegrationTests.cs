using KeysGateway.Core;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage.Sqlite;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Storage.Tests;

/// <summary>
/// The managed-object service over the real SQLite metadata store: name uniqueness across service instances and across
/// separate store instances on one database file (two gateway processes on one host).
/// </summary>
public sealed class SqliteServiceIntegrationTests : IDisposable
{
    private readonly string path = Path.Combine(Path.GetTempPath(), "kg-svc-" + Guid.NewGuid().ToString("N") + ".db");
    private readonly DevelopmentKeyProtector protector = new();
    private readonly InMemoryMaterialStore material = new();
    private readonly NamespaceId ns = NamespaceId.Parse("pg-a");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Concurrent_registrations_across_two_store_instances_yield_one_object_and_material_survives_reopen()
    {
        using SqliteMetadataStore storeA = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        using SqliteMetadataStore storeB = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        using ManagedObjectService a = Service(storeA);
        using ManagedObjectService b = Service(storeB);
        GatewayPrincipal client = new("pg", ns, GatewayPermissions.DatabaseClient, "test");

        Task<ManagedObject>[] attempts =
        [
            .. Enumerable.Range(0, 20).Select(i => Task.Run(
                () => (i % 2 == 0 ? a : b).RegisterAsync(client, Request("shared", (byte)i), Ct),
                Ct)),
        ];
        int ok = 0, duplicate = 0;
        foreach (Task<ManagedObject> attempt in attempts)
        {
            try
            {
                await attempt;
                ok++;
            }
            catch (GatewayException ex) when (ex.Error == GatewayError.DuplicateName)
            {
                duplicate++;
            }
        }

        Assert.Equal(1, ok);
        Assert.Equal(19, duplicate);

        string uid = Assert.Single((await a.LocateAsync(client, new LocateQuery { Name = "shared" }, Ct)).Ids).Value;
        using ManagedObjectWithMaterial fromA = await a.GetAsync(client, uid, Ct);

        // Reopen the database with a fresh store and service: the material is byte-identical.
        using SqliteMetadataStore reopened = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = path }, Ct);
        using ManagedObjectService c = Service(reopened);
        using ManagedObjectWithMaterial fromC = await c.GetAsync(client, uid, Ct);
        Assert.True(fromC.Material.FixedTimeEquals(fromA.Material.Span));
    }

    public void Dispose()
    {
        protector.Dispose();
        foreach (string file in new[] { path, path + "-wal", path + "-shm" })
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
                // best effort
            }
        }
    }

    private static RegisterRequest Request(string name, byte fill) => new()
    {
        Kind = ManagedObjectKind.SymmetricKey,
        Material = KeyMaterial.Create(32, s => s.Fill(fill)),
        Algorithm = "AES",
        LengthBits = 256,
        Names = [name],
    };

    private ManagedObjectService Service(IMetadataStore store)
        => new(new NamespaceRegistry([new GatewayNamespace(ns, store, material, protector, new NamespaceOptions())]), TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
}
