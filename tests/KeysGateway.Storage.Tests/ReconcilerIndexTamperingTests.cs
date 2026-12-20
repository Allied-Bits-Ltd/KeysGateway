using KeysGateway.Core;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Storage.Sqlite;
using KeysGateway.TestUtilities;

using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Storage.Tests;

/// <summary>
/// The reconciler decides only on verified documents: someone who can write to the
/// metadata store but not sign documents must not make it abandon committed objects and purge their material.
/// </summary>
public sealed class ReconcilerIndexTamperingTests : IDisposable
{
    private const string TamperStatusSql = "UPDATE kg_meta_index SET value = 'Provisional' WHERE field = 'status'";

    private const string CorruptDocumentSql = "UPDATE kg_meta SET body = X'00' WHERE k LIKE $key";

    private readonly string directory = Path.Combine(Path.GetTempPath(), "kg-reconcile-" + Guid.NewGuid().ToString("N"));
    private readonly CollectingLoggerFactory logs = new();

    public ReconcilerIndexTamperingTests() => Directory.CreateDirectory(directory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        logs.Dispose();
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: pooled connections may still hold the file briefly.
        }
    }

    [Fact]
    public async Task A_committed_key_listed_as_provisional_by_a_tampered_index_is_kept_with_its_material()
    {
        string db = Path.Combine(directory, "meta.db");
        NamespaceId nsId = NamespaceId.Parse("pg-a");
        using SqliteMetadataStore metadata = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = db }, Ct);
        InMemoryMaterialStore material = new();
        using DevelopmentKeyProtector protector = new();
        NamespaceRegistry registry = new([new GatewayNamespace(nsId, metadata, material, protector, new NamespaceOptions())]);
        ManualTimeProvider clock = new();
        using ManagedObjectService service = new(registry, clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal client = new("pg-tde-1", nsId, GatewayPermissions.DatabaseClient, "test");

        ManagedObject created = await service.RegisterAsync(client, Request("principal-key"), Ct);
        Assert.Equal(ObjectStatus.Committed, created.Status);

        // The attacker edits only the index rows; the signed document is untouched.
        Assert.True(await ExecuteAsync(db, TamperStatusSql) > 0);

        clock.Advance(TimeSpan.FromMinutes(16)); // past the provisional timeout
        Assert.Equal(0, await service.ReconcileAsync(nsId, Ct));

        using ManagedObjectWithMaterial read = await service.GetAsync(client, created.Uid, Ct);
        Assert.Equal(ObjectStatus.Committed, read.Metadata.Status);
        Assert.True(MaterialRecordId.TryParse(created.MaterialRecordId, out MaterialRecordId record));
        Assert.NotNull(await material.GetAsync(new MaterialPartition(nsId), record, Ct));

        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 1005);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains(created.Uid, warning.Message, StringComparison.Ordinal);
        Assert.Contains("Committed", warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1027); // nothing was abandoned
    }

    [Fact]
    public async Task A_document_that_fails_verification_is_skipped_and_the_rest_is_reconciled()
    {
        string db = Path.Combine(directory, "meta.db");
        NamespaceId nsId = NamespaceId.Parse("pg-a");
        using SqliteMetadataStore metadata = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = db }, Ct);
        InMemoryMaterialStore material = new();
        using DevelopmentKeyProtector protector = new();
        NamespaceRegistry registry = new([new GatewayNamespace(nsId, metadata, material, protector, new NamespaceOptions())]);
        ManualTimeProvider clock = new();
        using ManagedObjectService service = new(registry, clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal client = new("pg-tde-1", nsId, GatewayPermissions.DatabaseClient, "test");

        ManagedObject a = await service.RegisterAsync(client, Request("a"), Ct);
        ManagedObject b = await service.RegisterAsync(client, Request("b"), Ct);

        // Both documents are listed as Provisional; one of them is also corrupted.
        Assert.True(await ExecuteAsync(db, TamperStatusSql) > 0);
        Assert.True(await ExecuteAsync(db, CorruptDocumentSql, "%" + a.Uid) > 0);

        clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(0, await service.ReconcileAsync(nsId, Ct));

        Assert.Single(logs.Entries, e => e is { EventId: 1006, Level: LogLevel.Warning });
        Assert.Single(logs.Entries, e => e.EventId == 1005 && e.Message.Contains(b.Uid, StringComparison.Ordinal));
        using ManagedObjectWithMaterial read = await service.GetAsync(client, b.Uid, Ct);
        Assert.Equal(ObjectStatus.Committed, read.Metadata.Status);
    }

    private static RegisterRequest Request(string name) => new()
    {
        Kind = ManagedObjectKind.SymmetricKey,
        Material = KeyMaterial.Create(32, s => s.Fill(0x42)),
        Algorithm = "AES",
        LengthBits = 256,
        UsageMask = 12,
        Names = [name],
    };

    private static async Task<int> ExecuteAsync(string db, string sql, string? key = null)
    {
        await using SqliteConnection raw = new($"Data Source={db};Pooling=False");
        await raw.OpenAsync(Ct);
        await using SqliteCommand command = raw.CreateCommand();
#pragma warning disable CA2100 // Constant test statements (TamperStatusSql, CorruptDocumentSql) with a bound parameter.
        command.CommandText = sql;
#pragma warning restore CA2100
        command.Parameters.AddWithValue("$key", (object?)key ?? DBNull.Value);
        return await command.ExecuteNonQueryAsync(Ct);
    }
}
