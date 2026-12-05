using System.Text;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Tests;

/// <summary>The Debug and Trace events of the core: present for representative operations, and free of secrets.</summary>
public sealed class CoreLoggingTests
{
    // Distinctive values, so that any leak into a message is found.
    private static readonly byte[] KeyBytes = Encoding.ASCII.GetBytes("KEYMATERIAL-0123456789-ABCDEFGHI");
    private static readonly byte[] SecretJson = Encoding.UTF8.GetBytes("{\"password\":\"s3cr3t-Value-For-Log-Test\"}");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Object_operations_log_decisions_and_never_material()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(logs, new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Immediate });
        using ManagedObjectService service = new(env.Registry, env.Clock, logs.CreateLogger<ManagedObjectService>(), env.Plaintext);
        GatewayPrincipal admin = new("rule-admin", env.Namespace, GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy, "test");

        using KeyMaterial material = KeyMaterial.CopyFrom(KeyBytes);
        ManagedObject obj = await service.RegisterAsync(
            admin,
            new RegisterRequest { Kind = ManagedObjectKind.SymmetricKey, Material = material, Algorithm = "AES", LengthBits = 256, Names = ["db-key"] },
            Ct);
        using (ManagedObjectWithMaterial first = await service.GetAsync(admin, obj.Uid, Ct))
        using (ManagedObjectWithMaterial second = await service.GetAsync(admin, obj.Uid, Ct))
        {
            Assert.True(second.Material.FixedTimeEquals(KeyBytes));
        }

        await service.LocateAsync(admin, new LocateQuery { Name = "db-key" }, Ct);
        await service.ActivateAsync(admin, obj.Uid, Ct);
        await Assert.ThrowsAsync<GatewayException>(() => service.DestroyAsync(admin with { Permissions = GatewayPermissions.Read }, obj.Uid, Ct));
        await service.RevokeAsync(admin, obj.Uid, new RevocationRequest(Compromise: false, ReasonCode: 1, Message: null, CompromiseOccurrenceDate: null), Ct);
        await service.DestroyAsync(admin, obj.Uid, Ct);

        ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(env.Registry.GetNamespace(env.Namespace), deep: true, logs.CreateLogger("check"), Ct);
        Assert.Equal(0, report.Errors);

        AssertEvents(
            logs,
            [
                1020, 1021, 1022, 1023, 1024, 1029, 1030, 1031, 1032, 1033, 1035, 1037, 1038, 1039, 1060, 1062, 1063, 1067, 1080, 1081,
                1240, 1241, 1244, 1245, 1246, 1248, 1300, 1310, 1311, 1320, 1325, 1340, 1341, 1343, 1346, 1360, 1361,
            ]);
        AssertNoSecrets(logs, KeyBytes);
        await AssertCheckValueOnlyInWarningAsync(logs, env);
    }

    [Fact]
    public async Task Kv_operations_log_decisions_and_never_secret_data()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(logs, new NamespaceOptions { AllowDestroy = true, DestroyPolicy = DestroyPolicy.Purge });
        using KvService kv = new(env.Registry, env.Clock, logs.CreateLogger<KvService>(), env.Plaintext);
        KvMount mount = new("secret", env.Namespace, KvWritePolicy.Versioned);
        GatewayPrincipal client = new("token-app", env.Namespace, GatewayPermissions.DatabaseClient | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes, "test");

        await kv.WriteAsync(client, mount, "app/db", SecretJson, 0, Ct);
        await Assert.ThrowsAsync<GatewayException>(() => kv.WriteAsync(client, mount, "app/db", SecretJson, 5, Ct));
        await kv.WriteAsync(client, mount, "app/db", SecretJson, 1, Ct);
        using (KvReadResult? read = await kv.ReadAsync(client, mount, "app/db", 1, Ct))
        using (KvReadResult? again = await kv.ReadAsync(client, mount, "app/db", 1, Ct))
        {
            Assert.True(again!.Data!.FixedTimeEquals(SecretJson));
        }

        await kv.UpdateMetadataAsync(client, mount, "app/db", 5, null, null, Ct);
        await kv.ListAsync(client, mount, "app", Ct);
        await kv.DestroyAsync(client, mount, "app/db", [1], Ct);
        await Assert.ThrowsAsync<GatewayException>(() => kv.ReadAsync(client with { Namespace = NamespaceId.Parse("other") }, mount, "app/db", null, Ct));

        AssertEvents(
            logs,
            [1080, 1081, 1120, 1121, 1123, 1124, 1126, 1130, 1132, 1134, 1136, 1137, 1139, 1141, 1142, 1143, 1149, 1150, 1340, 1341, 1343, 1346]);
        AssertNoSecrets(logs, SecretJson);
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("s3cr3t", StringComparison.Ordinal));
    }

    [Fact]
    public void Rate_limiter_logs_refusals_at_debug_and_permits_at_trace()
    {
        using CollectingLoggerFactory logs = new();
        using PrincipalRateLimiter limiter = new(1, 2) { Logger = logs.CreateLogger("rate") };
        Assert.True(limiter.TryAcquire("kmip", "rule-a", "10.0.0.5:5000"));
        Assert.True(limiter.TryAcquire("kmip", "rule-a", "10.0.0.5:5000"));
        Assert.False(limiter.TryAcquire("kmip", "rule-a", "10.0.0.5:5000"));
        Assert.False(limiter.TryAcquire("vault", null, "10.0.0.6", 3));

        Assert.Equal(2, logs.Entries.Count(e => e is { EventId: 1402, Level: LogLevel.Trace }));
        Assert.Single(logs.Entries, e => e is { EventId: 1400, Level: LogLevel.Debug } && e.Message.Contains("rule-a", StringComparison.Ordinal));
        Assert.Single(logs.Entries, e => e is { EventId: 1401, Level: LogLevel.Debug } && e.Message.Contains("10.0.0.6", StringComparison.Ordinal));
    }

    private static void AssertEvents(CollectingLoggerFactory logs, int[] expected)
    {
        HashSet<int> seen = [.. logs.Entries.Select(e => e.EventId)];
        Assert.All(expected, id => Assert.Contains(id, seen));
        Assert.All(
            logs.Entries.Where(e => e.EventId is >= 1020 and < 1500 and not (>= 1100 and < 1120) and not (>= 1200 and < 1220)),
            e => Assert.True(e.Level is LogLevel.Debug or LogLevel.Trace, $"{e.EventId} is {e.Level}"));
    }

    private static void AssertNoSecrets(CollectingLoggerFactory logs, byte[] secret)
    {
        string[] forms = [Encoding.UTF8.GetString(secret), Convert.ToBase64String(secret), Convert.ToHexString(secret), Convert.ToHexStringLower(secret)];
        foreach (CollectingLoggerFactory.LogEntry entry in logs.Entries)
        {
            foreach (string form in forms)
            {
                Assert.DoesNotContain(form, entry.Message, StringComparison.Ordinal);
            }
        }
    }

    // The root-key check value is shown only by the existing Warning that asks the operator to pin it.
    private static async Task AssertCheckValueOnlyInWarningAsync(CollectingLoggerFactory logs, Env env)
    {
        using NamespaceKeys keys = (await NamespaceKeyring.LoadExistingAsync(env.Registry.GetNamespace(env.Namespace), Ct))!;
        Assert.All(
            logs.Entries.Where(e => e.Message.Contains(keys.CheckValue, StringComparison.Ordinal)),
            e => Assert.Equal(1010, e.EventId));
    }

    private sealed class Env : IDisposable
    {
        private readonly DevelopmentKeyProtector protector;

        public Env(CollectingLoggerFactory logs, NamespaceOptions options)
        {
            Namespace = NamespaceId.Parse("pg-log");
            Clock = new ServiceFixture.ManualClock(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
            protector = new DevelopmentKeyProtector { Logger = logs.CreateLogger("dev") };
            InMemoryMetadataStore metadata = new() { Logger = logs.CreateLogger("meta") };
            CachingMaterialStore material = new(new InMemoryMaterialStore(Clock) { Logger = logs.CreateLogger("mat") }) { Logger = logs.CreateLogger("cache") };
            Plaintext = new PlaintextCache(TimeSpan.FromSeconds(60), Clock) { Logger = logs.CreateLogger("plain") };
            Registry = new NamespaceRegistry([new GatewayNamespace(Namespace, metadata, material, protector, options)]);
        }

        public NamespaceId Namespace { get; }

        public ServiceFixture.ManualClock Clock { get; }

        public NamespaceRegistry Registry { get; }

        public PlaintextCache Plaintext { get; }

        public void Dispose()
        {
            Plaintext.Dispose();
            protector.Dispose();
        }
    }
}
