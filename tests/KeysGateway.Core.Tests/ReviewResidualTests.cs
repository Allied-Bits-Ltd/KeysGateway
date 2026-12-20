using System.Text;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>
/// The rebuild reports every choice between competing records, a
/// backend that keeps refusing a deletion warns once per object, and objects stored before the Object Group limit
/// stay usable.
/// </summary>
public sealed class ReviewResidualTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;
    private static readonly byte[] SecretValue = Encoding.UTF8.GetBytes("{\"password\":\"rebuild-S3cret-Value\"}");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Rebuild_reports_every_choice_between_competing_records()
    {
        // The newest Created won a name and the highest KV version became current without a word.
        using ServiceFixture f = new();
        using KvService kv = new(f.Registry, f.Clock, NullLogger<KvService>.Instance);
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        KvMount mount = new("secret", f.Namespace, KvWritePolicy.Versioned);

        ManagedObject old = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x01), Ct);
        await f.Service.UpdateAttributesAsync(admin, old.Uid, o => o with { Names = [] }, Ct);
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        ManagedObject newer = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x02), Ct);
        await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("alone", 0x03), Ct);
        await kv.WriteAsync(admin, mount, "app/db", SecretValue, null, Ct);
        await kv.WriteAsync(admin, mount, "app/db", SecretValue, null, Ct);
        await kv.WriteAsync(admin, mount, "single", SecretValue, null, Ct);

        using CollectingLoggerFactory logs = new();
        GatewayNamespace target = f.Registry.GetNamespace(f.Namespace) with { Metadata = new InMemoryMetadataStore() };
        RebuildReport report = await new MetadataRebuilder(f.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);

        Assert.Equal(2, report.Decisions.Count);
        RebuildDecision name = Assert.Single(report.Decisions, d => d.Rule == "newest-object");
        Assert.Equal("shared", name.Subject);
        Assert.Equal(newer.MaterialRecordId, name.Chosen);
        Assert.Equal([.. new[] { old.MaterialRecordId!, newer.MaterialRecordId! }.Order(StringComparer.Ordinal)], name.Candidates);
        RebuildDecision current = Assert.Single(report.Decisions, d => d.Rule == "highest-version");
        Assert.Equal("secret/app/db", current.Subject);
        Assert.Equal(2, current.Candidates.Count);
        Assert.Contains(current.Chosen, current.Candidates);

        List<CollectingLoggerFactory.LogEntry> decisions = [.. logs.Entries.Where(e => e.EventId == 1370)];
        Assert.Equal(2, decisions.Count);
        Assert.All(decisions, e => Assert.Equal(LogLevel.Warning, e.Level));
        Assert.Contains(decisions, e => e.Message.Contains(newer.MaterialRecordId!, StringComparison.Ordinal) && e.Message.Contains(old.MaterialRecordId!, StringComparison.Ordinal) && e.Message.Contains("newest-object", StringComparison.Ordinal));
        Assert.Contains(decisions, e => e.Message.Contains("secret/app/db", StringComparison.Ordinal) && e.Message.Contains(current.Chosen, StringComparison.Ordinal));
        CollectingLoggerFactory.LogEntry summary = Assert.Single(logs.Entries, e => e.EventId == 1371);
        Assert.Equal(LogLevel.Warning, summary.Level);
        Assert.Contains("2 choices", summary.Message, StringComparison.Ordinal);

        string[] forms = [Encoding.UTF8.GetString(SecretValue), Convert.ToBase64String(SecretValue), Convert.ToHexString(SecretValue), Convert.ToHexStringLower(SecretValue), "rebuild-S3cret"];
        Assert.All(logs.Entries, e => Assert.All(forms, s => Assert.DoesNotContain(s, e.Text, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_rebuild_without_competing_records_reports_no_choice()
    {
        using ServiceFixture f = new();
        await f.Service.RegisterAsync(f.Client, ServiceFixture.AesKey("one"), Ct);
        using CollectingLoggerFactory logs = new();
        GatewayNamespace target = f.Registry.GetNamespace(f.Namespace) with { Metadata = new InMemoryMetadataStore() };
        RebuildReport report = await new MetadataRebuilder(f.Clock, logs.CreateLogger("rebuild")) { ListingPassDelay = TimeSpan.Zero }.RebuildAsync(target, Ct);
        Assert.Empty(report.Decisions);
        Assert.DoesNotContain(logs.Entries, e => e.EventId is 1370 or 1371);
    }

    [Fact]
    public async Task A_deletion_the_backend_keeps_refusing_warns_once_per_object()
    {
        LifecycleTests.FlakyMaterialStore flaky = new() { RefuseDeletion = true };
        using CollectingLoggerFactory logs = new();
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Immediate }, material: flaky);
        using ManagedObjectService service = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        ManagedObject obj = await service.RegisterAsync(admin, ServiceFixture.AesKey("refused"), Ct);
        await service.DestroyAsync(admin, obj.Uid, Ct);
        for (int pass = 0; pass < 5; pass++)
        {
            Assert.Equal(0, await service.RetireDestroyedMaterialAsync(f.Namespace, Ct));
        }

        CollectingLoggerFactory.LogEntry warning = Assert.Single(logs.Entries, e => e.EventId == 1008);
        Assert.Equal(LogLevel.Warning, warning.Level);
        List<CollectingLoggerFactory.LogEntry> later = [.. logs.Entries.Where(e => e.EventId == 1372)];
        Assert.Equal(5, later.Count);
        Assert.All(later, e => Assert.Equal(LogLevel.Debug, e.Level));
        Assert.All(later, e => Assert.Contains("(Refused)", e.Message, StringComparison.Ordinal));

        // Another process (here: another service instance) warns again once.
        using ManagedObjectService restarted = new(f.Registry, f.Clock, logs.CreateLogger<ManagedObjectService>());
        await restarted.RetireDestroyedMaterialAsync(f.Namespace, Ct);
        Assert.Equal(2, logs.Entries.Count(e => e.EventId == 1008));
    }

    [Fact]
    public async Task An_object_stored_above_the_group_limit_stays_usable_and_can_only_lose_groups()
    {
        // Objects stored before the limit of 64 Object Groups may hold more.
        using ServiceFixture f = new(new NamespaceOptions { MaxGroupsPerObject = 1000 });
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        string[] groups = [.. Enumerable.Range(0, 70).Select(i => "g" + i)];
        ManagedObject legacy = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("legacy") with { Groups = groups }, Ct);

        NamespaceOptions limited = new();
        Assert.Equal(64, limited.MaxGroupsPerObject);
        NamespaceRegistry registry = new([new GatewayNamespace(f.Namespace, f.Metadata, f.Material, f.Protector, limited)]);
        using ManagedObjectService service = new(registry, f.Clock, NullLogger<ManagedObjectService>.Instance);

        Assert.Equal(70, (await service.GetMetadataAsync(admin, legacy.Uid, Ct)).Groups.Count);
        using (ManagedObjectWithMaterial got = await service.GetAsync(admin, legacy.Uid, Ct))
        {
            Assert.Equal(32, got.Material.Length);
        }

        Assert.Equal(legacy.Uid, Assert.Single((await service.LocateAsync(admin, new LocateQuery { Group = "g69" }, Ct)).Ids).Value);

        GatewayException added = await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Groups = [.. o.Groups, "new"] }, Ct));
        Assert.Equal(GatewayError.InvalidRequest, added.Error);
        GatewayException replaced = await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Groups = [.. o.Groups.Skip(1), "new"] }, Ct));
        Assert.Equal(GatewayError.InvalidRequest, replaced.Error);

        ManagedObject fewer = await service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Groups = [.. o.Groups.Skip(1)] }, Ct);
        Assert.Equal(69, fewer.Groups.Count);
        ManagedObject renamed = await service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Names = ["legacy", "second"] }, Ct);
        Assert.Equal(69, renamed.Groups.Count);
        ManagedObject within = await service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Groups = [.. o.Groups.Take(64)] }, Ct);
        Assert.Equal(64, within.Groups.Count);
        Assert.Equal(GatewayError.InvalidRequest, (await Assert.ThrowsAsync<GatewayException>(() => service.UpdateAttributesAsync(admin, legacy.Uid, o => o with { Groups = [.. o.Groups, "new"] }, Ct))).Error);
    }
}
