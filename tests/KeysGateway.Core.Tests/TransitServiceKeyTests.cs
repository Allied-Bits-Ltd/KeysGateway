using System.Runtime.CompilerServices;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>Transit key management: create, read, list, rotate and configure.</summary>
public sealed class TransitServiceKeyTests
{
    private const GatewayPermissions All =
        GatewayPermissions.TransitClient | GatewayPermissions.Create | GatewayPermissions.Locate | GatewayPermissions.Lifecycle;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Create_DefaultsToAes256Gcm96_Version1()
    {
        using Env env = new();
        Assert.True(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));

        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.NotNull(info);
        Assert.Equal("aes256-gcm96", info.Type);
        Assert.Equal(1, info.LatestVersion);
        Assert.Equal([(1, env.Fixture.Clock.GetUtcNow())], info.Versions);
        Assert.Equal(1, info.MinDecryptionVersion);
        Assert.Equal(0, info.MinEncryptionVersion);
        Assert.Single(await env.RecordsAsync());
    }

    [Fact]
    public async Task Create_Existing_ReturnsFalseAndKeepsVersions()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.False(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));
        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal(2, info!.LatestVersion);
        Assert.Equal(2, (await env.RecordsAsync()).Count);
    }

    [Theory]
    [InlineData("type-chacha")]
    [InlineData("type-unknown")]
    [InlineData("derived")]
    [InlineData("convergent")]
    [InlineData("exportable")]
    [InlineData("plaintext-backup")]
    [InlineData("auto-rotate")]
    public async Task Create_RejectsUnsupported(string setting)
    {
        using Env env = new();
        TransitKeySettings settings = setting switch
        {
            "type-chacha" => new() { Type = "chacha20-poly1305" },
            "type-unknown" => new() { Type = "foo" },
            "derived" => new() { Derived = true },
            "convergent" => new() { ConvergentEncryption = true },
            "exportable" => new() { Exportable = true },
            "plaintext-backup" => new() { AllowPlaintextBackup = true },
            _ => new() { AutoRotatePeriodSeconds = 3600 },
        };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", settings, Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.Empty(await env.RecordsAsync());
    }

    [Theory]
    [InlineData("type-unknown", "unknown key type foo")]
    [InlineData("convergent", "convergent encryption requires derivation to be enabled")]
    public async Task Create_RejectsWithVaultsTexts(string setting, string text)
    {
        using Env env = new();
        TransitKeySettings settings = setting == "convergent" ? new() { ConvergentEncryption = true } : new() { Type = "foo" };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", settings, Ct));

        Assert.Equal(text, ex.Message);
    }

    [Fact]
    public async Task EnsureKey_CreatesOrReturnsTheExistingKey()
    {
        using Env env = new();

        TransitKeyInfo created = await env.Transit.EnsureKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        TransitKeyInfo existing = await env.Transit.EnsureKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);

        Assert.Equal(("orders", 1), (created.Name, created.LatestVersion));
        Assert.Equal(2, existing.LatestVersion);
        Assert.Equal(2, (await env.RecordsAsync()).Count);
    }

    [Fact]
    public async Task Create_ExplicitDefaultType_IsAccepted()
    {
        using Env env = new();
        Assert.True(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings { Type = "aes256-gcm96" }, Ct));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a/b")]
    [InlineData("/a")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a\u0001b")]
    [InlineData("long")]
    public async Task KeyNames_AreValidatedLikeOnePathSegment(string name)
    {
        using Env env = new();
        string actual = name == "long" ? new string('k', 513) : name;
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.CreateKeyAsync(env.Client, env.Mount, actual, new TransitKeySettings(), Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Empty(await env.RecordsAsync());
    }

    [Fact]
    public async Task KeyNames_Of512Characters_AreAccepted()
    {
        using Env env = new();
        string name = new('k', 512);
        Assert.True(await env.Transit.CreateKeyAsync(env.Client, env.Mount, name, new TransitKeySettings(), Ct));
        Assert.Equal([name], await env.Transit.ListKeysAsync(env.Client, env.Mount, Ct));
    }

    [Fact]
    public async Task Read_ReturnsAllInfoFields()
    {
        using Env env = new();
        DateTimeOffset t1 = env.Fixture.Clock.GetUtcNow();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        env.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        DateTimeOffset t2 = env.Fixture.Clock.GetUtcNow();
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 2, DeletionAllowed = true }, Ct);

        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.NotNull(info);
        Assert.Equal("orders", info.Name);
        Assert.Equal("aes256-gcm96", info.Type);
        Assert.Equal([(1, t1), (2, t2)], info.Versions);
        Assert.Equal(2, info.LatestVersion);
        Assert.Equal(2, info.MinDecryptionVersion);
        Assert.Equal(0, info.MinEncryptionVersion);
        Assert.Equal(0, info.MinAvailableVersion);
        Assert.True(info.DeletionAllowed);
        Assert.False(info.Derived);
        Assert.False(info.Exportable);
        Assert.False(info.AllowPlaintextBackup);
        Assert.False(info.ConvergentEncryption);
        Assert.Equal(0, info.ConvergentVersion);
        Assert.Equal(string.Empty, info.Kdf);
        Assert.Equal(0, info.AutoRotatePeriodSeconds);
    }

    [Fact]
    public async Task Read_Missing_ReturnsNull()
    {
        using Env env = new();
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "nope", Ct));
    }

    [Fact]
    public async Task List_ReturnsOnlyThisMount()
    {
        using Env env = new();
        TransitMount other = new("transit2", env.Fixture.Namespace);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "b", new TransitKeySettings(), Ct);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "a", new TransitKeySettings(), Ct);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "B", new TransitKeySettings(), Ct);
        await env.Transit.CreateKeyAsync(env.Client, other, "c", new TransitKeySettings(), Ct);

        Assert.Equal(["B", "a", "b"], await env.Transit.ListKeysAsync(env.Client, env.Mount, Ct));
        Assert.Equal(["c"], await env.Transit.ListKeysAsync(env.Client, other, Ct));
        Assert.Empty(await env.Transit.ListKeysAsync(env.Client, new TransitMount("transit3", env.Fixture.Namespace), Ct));
    }

    [Fact]
    public async Task SameNameInTwoMounts_AreIndependent()
    {
        using Env env = new();
        TransitMount other = new("transit2", env.Fixture.Namespace);
        using KvService kv = new(env.Fixture.Registry, env.Fixture.Clock, NullLogger<KvService>.Instance);
        KvMount kvMount = new("transit", env.Fixture.Namespace, KvWritePolicy.Versioned);
        GatewayPrincipal client = env.Client with { Permissions = All | GatewayPermissions.Read };

        await env.Transit.CreateKeyAsync(client, env.Mount, "k", new TransitKeySettings(), Ct);
        await env.Transit.CreateKeyAsync(client, other, "k", new TransitKeySettings(), Ct);
        await kv.WriteAsync(client, kvMount, "k", Encoding.UTF8.GetBytes("{\"a\":\"1\"}"), null, Ct);
        await env.Transit.RotateKeyAsync(client, env.Mount, "k", Ct);
        await env.Transit.RotateKeyAsync(client, env.Mount, "k", Ct);
        await env.Transit.ConfigureKeyAsync(client, other, "k", new TransitKeyConfigChange { DeletionAllowed = true }, Ct);

        TransitKeyInfo? first = await env.Transit.ReadKeyAsync(client, env.Mount, "k", Ct);
        TransitKeyInfo? second = await env.Transit.ReadKeyAsync(client, other, "k", Ct);
        Assert.Equal(3, first!.LatestVersion);
        Assert.False(first.DeletionAllowed);
        Assert.Equal(1, second!.LatestVersion);
        Assert.True(second.DeletionAllowed);

        using (KvReadResult? secret = await kv.ReadAsync(client, kvMount, "k", null, Ct))
        {
            Assert.Equal(1, secret!.Version.Version);
            Assert.True(secret.Data!.FixedTimeEquals(Encoding.UTF8.GetBytes("{\"a\":\"1\"}")));
        }

        Assert.Equal(["k"], await kv.ListAsync(client, kvMount, string.Empty, Ct));
        Assert.Equal(["k"], await env.Transit.ListKeysAsync(client, env.Mount, Ct));
        Assert.Equal(5, (await env.RecordsAsync()).Count);
    }

    [Fact]
    public async Task Rotate_AddsVersion_KeepsOld()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        TransitKeyInfo rotated = await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.Equal(2, rotated.LatestVersion);
        Assert.Equal([1, 2], rotated.Versions.Select(v => v.Version));
        List<MaterialRecordInfo> records = await env.RecordsAsync();
        Assert.Equal(2, records.Count);
        Assert.Equal(2, records.Select(r => r.Id.Value).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task Rotate_Parallel_GivesConsecutiveVersions()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        TransitKeyInfo[] results = await Task.WhenAll(Enumerable.Range(0, 10).Select(
            _ => Task.Run(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct), Ct)));

        Assert.Equal(Enumerable.Range(2, 10), results.Select(r => r.LatestVersion).Order());
        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal(11, info!.LatestVersion);
        Assert.Equal(Enumerable.Range(1, 11), info.Versions.Select(v => v.Version));
        Assert.Equal(11, (await env.RecordsAsync()).Count); // the losers' records were purged
    }

    [Fact]
    public async Task Rotate_LostRace_PurgesTheOrphanedRecordAndRetries()
    {
        RacingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(metadata: metadata);
        using TransitService rival = env.Fixture.NewTransit();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.RunBeforeNextReplace(() => rival.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        TransitKeyInfo mine = await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.Equal(3, mine.LatestVersion);
        Assert.Equal(3, (await env.RecordsAsync()).Count);
    }

    [Fact]
    public async Task Create_LostRace_ReturnsFalseAndPurgesTheOrphanedRecord()
    {
        RacingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(metadata: metadata);
        using TransitService rival = env.Fixture.NewTransit();
        metadata.RunBeforeNextInsert(() => rival.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));

        Assert.False(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));
        Assert.Equal(1, (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!.LatestVersion);
        Assert.Single(await env.RecordsAsync());
    }

    [Fact]
    public async Task Rotate_AtCap_Refused()
    {
        using Env env = new(maxVersions: 3);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
        Assert.Equal(3, (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!.LatestVersion);
        Assert.Equal(3, (await env.RecordsAsync()).Count);
    }

    [Fact]
    public void VersionCap_DefaultsTo1000()
    {
        using ServiceFixture fixture = new();
        using TransitService transit = fixture.NewTransit();
        Assert.Equal(1000, transit.MaxVersions);
    }

    [Fact]
    public async Task RotateAndConfig_MissingKey_AnswerVaultsTexts()
    {
        using Env env = new();
        GatewayException rotate = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "nope", Ct));
        GatewayException config = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "nope", new TransitKeyConfigChange { DeletionAllowed = true }, Ct));

        // As Vault, the key is looked up before the settings are checked.
        GatewayException unsupported = await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "nope", new TransitKeyConfigChange { Exportable = true }, Ct));

        Assert.All([rotate, config, unsupported], ex => Assert.Equal(GatewayError.InvalidRequest, ex.Error));
        Assert.Equal("key not found", rotate.Message);
        Assert.Equal("no existing key named nope could be found", config.Message);
        Assert.Equal("no existing key named nope could be found", unsupported.Message);
        Assert.Empty(await env.RecordsAsync());
    }

    [Fact]
    public async Task Config_MinVersions_Rules()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.Equal(1, (await ConfigAsync(new() { MinDecryptionVersion = 0 })).MinDecryptionVersion);
        await RefusedAsync(new() { MinDecryptionVersion = 4 }, "cannot set min decryption version of 4, latest key version is 3");
        await RefusedAsync(new() { MinDecryptionVersion = -1 }, "min decryption version cannot be negative");
        await RefusedAsync(new() { MinEncryptionVersion = 4 }, "cannot set min encryption version of 4, latest key version is 3");
        await RefusedAsync(new() { MinEncryptionVersion = -1 }, "min encryption version cannot be negative");

        Assert.Equal(2, (await ConfigAsync(new() { MinDecryptionVersion = 2 })).MinDecryptionVersion);
        await RefusedAsync(
            new() { MinEncryptionVersion = 1 },
            "cannot set min encryption/decryption values; min encryption version of 1 must be greater than or equal to min decryption version of 2");
        Assert.Equal(3, (await ConfigAsync(new() { MinEncryptionVersion = 3 })).MinEncryptionVersion);
        Assert.Equal(2, (await ConfigAsync(new() { MinEncryptionVersion = 2 })).MinEncryptionVersion);

        // Would leave min_encryption_version below it.
        await RefusedAsync(
            new() { MinDecryptionVersion = 3 },
            "cannot set min encryption/decryption values; min encryption version of 2 must be greater than or equal to min decryption version of 3");
        TransitKeyInfo both = await ConfigAsync(new() { MinDecryptionVersion = 3, MinEncryptionVersion = 3 });
        Assert.Equal((3, 3), (both.MinDecryptionVersion, both.MinEncryptionVersion));
        Assert.Equal(0, (await ConfigAsync(new() { MinEncryptionVersion = 0 })).MinEncryptionVersion);

        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal((3, 0), (info!.MinDecryptionVersion, info.MinEncryptionVersion));

        Task<TransitKeyInfo> ConfigAsync(TransitKeyConfigChange change) => env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "orders", change, Ct);

        async Task RefusedAsync(TransitKeyConfigChange change, string text)
        {
            TransitKeyInfo before = (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!;
            GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => ConfigAsync(change));
            Assert.Equal(GatewayError.InvalidRequest, ex.Error);
            Assert.Equal(text, ex.Message);
            TransitKeyInfo after = (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!;
            Assert.Equal((before.MinDecryptionVersion, before.MinEncryptionVersion), (after.MinDecryptionVersion, after.MinEncryptionVersion));
        }
    }

    [Theory]
    [InlineData("exportable")]
    [InlineData("plaintext-backup")]
    [InlineData("auto-rotate")]
    public async Task Config_Unsupported_Refused(string setting)
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        TransitKeyConfigChange change = setting switch
        {
            "exportable" => new() { Exportable = true },
            "plaintext-backup" => new() { AllowPlaintextBackup = true },
            _ => new() { AutoRotatePeriodSeconds = 60 },
        };

        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "orders", change, Ct));
        Assert.Equal(GatewayError.InvalidRequest, ex.Error);
    }

    [Fact]
    public async Task Config_DefaultValuesOfUnsupportedSettings_AreAccepted()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        TransitKeyInfo info = await env.Transit.ConfigureKeyAsync(
            env.Client, env.Mount, "orders", new TransitKeyConfigChange { Exportable = false, AllowPlaintextBackup = false, AutoRotatePeriodSeconds = 0 }, Ct);
        Assert.False(info.Exportable);
        Assert.Equal(0, info.AutoRotatePeriodSeconds);
    }

    [Theory]
    [InlineData("create", GatewayPermissions.Create)]
    [InlineData("read", GatewayPermissions.ReadMetadata)]
    [InlineData("list", GatewayPermissions.Locate)]
    [InlineData("rotate", GatewayPermissions.Lifecycle)]
    [InlineData("config", GatewayPermissions.Lifecycle)]
    public async Task Permissions(string operation, GatewayPermissions needed)
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "existing", new TransitKeySettings(), Ct);

        GatewayPrincipal lacking = env.Client with { Permissions = All & ~needed };
        GatewayPrincipal foreign = env.Client with { Namespace = NamespaceId.Parse("other"), Permissions = All };
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => RunAsync(lacking))).Error);
        Assert.Equal(GatewayError.PermissionDenied, (await Assert.ThrowsAsync<GatewayException>(() => RunAsync(foreign))).Error);
        await RunAsync(env.Client with { Permissions = needed });

        Task RunAsync(GatewayPrincipal p) => operation switch
        {
            "create" => env.Transit.CreateKeyAsync(p, env.Mount, "new", new TransitKeySettings(), Ct),
            "read" => env.Transit.ReadKeyAsync(p, env.Mount, "existing", Ct),
            "list" => env.Transit.ListKeysAsync(p, env.Mount, Ct),
            "rotate" => env.Transit.RotateKeyAsync(p, env.Mount, "existing", Ct),
            _ => env.Transit.ConfigureKeyAsync(p, env.Mount, "existing", new TransitKeyConfigChange { DeletionAllowed = true }, Ct),
        };
    }

    [Fact]
    public async Task Material_HasKeyAndHmacKey()
    {
        using Env env = new();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);

        MaterialRecordInfo info = Assert.Single(await env.RecordsAsync());
        ProtectedRecord? record = await env.Fixture.Material.GetAsync(new MaterialPartition(env.Fixture.Namespace), info.Id, Ct);
        EnvelopeHeader header = EnvelopeRecord.ReadHeader(record!);
        Assert.Equal(ManagedObjectKind.TransitKeyVersion, header.Kind);
        Assert.Equal(64, header.LengthBytes);

        (SealedDescriptor descriptor, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record!, header, env.Fixture.Protector, Ct);
        using (material)
        {
            Assert.Equal(64, material.Length);
            Assert.False(material.Span[..32].SequenceEqual(material.Span[32..]));
            Assert.Contains(material.Span[..32].ToArray(), b => b != 0);
            Assert.Contains(material.Span[32..].ToArray(), b => b != 0);
        }

        Assert.Equal("transit", descriptor.TransitMount);
        Assert.Equal("orders", descriptor.TransitKey);
        Assert.Equal(1, descriptor.TransitVersion);
        Assert.Equal(1, descriptor.TransitGeneration);
        Assert.Equal("aes256-gcm96", descriptor.TransitKeyType);
    }

    [Fact]
    public async Task Logs_KeyEvents_AndNeverKeyBytes()
    {
        using CollectingLoggerFactory logs = new();
        using Env env = new(logs.CreateLogger<TransitService>(), maxVersions: 3);
        GatewayPrincipal client = env.Client with { Id = "token-app" };

        await env.Transit.CreateKeyAsync(client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.CreateKeyAsync(client, env.Mount, "orders", new TransitKeySettings(), Ct);
        await env.Transit.RotateKeyAsync(client, env.Mount, "orders", Ct);
        await env.Transit.ConfigureKeyAsync(client, env.Mount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 2, DeletionAllowed = true }, Ct);
        await env.Transit.ConfigureKeyAsync(client, env.Mount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 2 }, Ct);
        await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.ConfigureKeyAsync(client, env.Mount, "orders", new TransitKeyConfigChange { MinDecryptionVersion = 9 }, Ct));
        await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.ConfigureKeyAsync(client, env.Mount, "orders", new TransitKeyConfigChange { Exportable = true }, Ct));
        await env.Transit.ReadKeyAsync(client, env.Mount, "orders", Ct);
        await env.Transit.ReadKeyAsync(client, env.Mount, "missing", Ct);
        await env.Transit.ListKeysAsync(client, env.Mount, Ct);
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RotateKeyAsync(client, env.Mount, "missing", Ct));
        await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.RotateKeyAsync(client with { Permissions = GatewayPermissions.TransitClient }, env.Mount, "orders", Ct));
        await Assert.ThrowsAsync<GatewayException>(
            () => env.Transit.ReadKeyAsync(client with { Namespace = NamespaceId.Parse("other") }, env.Mount, "orders", Ct));
        await env.Transit.RotateKeyAsync(client, env.Mount, "orders", Ct);
        await Assert.ThrowsAsync<GatewayException>(() => env.Transit.RotateKeyAsync(client, env.Mount, "orders", Ct));

        HashSet<int> seen = [.. logs.Entries.Select(e => e.EventId)];
        Assert.All([1510, 1511, 1512, 1520, 1521, 1522, 1523, 1524, 1525, 1526, 1527, 1528, 1529, 1530, 1531, 1540, 1541], id => Assert.Contains(id, seen));
        Assert.All(
            logs.Entries.Where(e => e.EventId is >= 1520 and < 1550),
            e => Assert.True(e.Level is LogLevel.Debug or LogLevel.Trace, $"{e.EventId} is {e.Level}"));

        CollectingLoggerFactory.LogEntry created = Assert.Single(logs.Entries, e => e.EventId == 1510);
        Assert.Equal(LogLevel.Information, created.Level);
        AssertMentions(created, "transit", "orders", "version 1", "token-app");
        CollectingLoggerFactory.LogEntry[] rotated = [.. logs.Entries.Where(e => e.EventId == 1511)];
        Assert.Equal(2, rotated.Length);
        Assert.All(rotated, e => Assert.Equal(LogLevel.Information, e.Level));
        AssertMentions(rotated[0], "transit", "orders", "version 2", "token-app");
        AssertMentions(rotated[1], "version 3");
        CollectingLoggerFactory.LogEntry changed = Assert.Single(logs.Entries, e => e.EventId == 1512);
        Assert.Equal(LogLevel.Information, changed.Level);
        AssertMentions(changed, "transit", "orders", "token-app", "min_decryption_version 1 -> 2", "deletion_allowed false -> true");
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1528), "too-many-versions");
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1529), "above-latest");
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1527), "exportable");

        await AssertNoKeyBytesAsync(env, logs);
    }

    [Fact]
    public async Task Logs_CasRetryAndDiscardedRecord()
    {
        using CollectingLoggerFactory logs = new();
        RacingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata);
        using TransitService rival = env.Fixture.NewTransit();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.RunBeforeNextReplace(() => rival.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        CollectingLoggerFactory.LogEntry retry = Assert.Single(logs.Entries, e => e.EventId == 1542);
        Assert.Equal(LogLevel.Trace, retry.Level);
        CollectingLoggerFactory.LogEntry discarded = Assert.Single(logs.Entries, e => e.EventId == 1532);
        Assert.Equal(LogLevel.Debug, discarded.Level);
        AssertMentions(discarded, "lost-race");
        await AssertNoKeyBytesAsync(env, logs);
    }

    [Fact]
    public async Task Logs_DeferredCleanup_WhenThePurgeOfALostRaceFails()
    {
        using CollectingLoggerFactory logs = new();
        RacingMetadataStore metadata = new(new InMemoryMetadataStore());
        InMemoryMaterialStore inner = new();
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata, material: new NoDeletionMaterialStore(inner));
        using TransitService rival = env.Fixture.NewTransit();
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.RunBeforeNextReplace(() => rival.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        TransitKeyInfo info = await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);

        Assert.Equal(3, info.LatestVersion);
        CollectingLoggerFactory.LogEntry deferred = Assert.Single(logs.Entries, e => e.EventId == 1513);
        Assert.Equal(LogLevel.Warning, deferred.Level);
        AssertMentions(deferred, "transit", nameof(StorageUnavailableException));
        Assert.Equal(4, (await env.RecordsAsync()).Count); // the orphan stays until it is cleaned up

        // It is tagged as destroyed, so that a metadata rebuild skips it, and left to the reconciler.
        MaterialRecordInfo orphan = Assert.Single(await env.RecordsAsync(), r => r.IsDestroyed);
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1610), "transit", orphan.Id.Value);
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1612), orphan.Id.Value, "(purge-failed)");
    }

    [Fact]
    public async Task Rotate_DocumentWriteFails_PurgesTheUnreferencedRecord()
    {
        // The write of the key document fails without taking effect: the new version's record is referenced by nothing
        // and is purged, so that a retry's record for the same version has no competitor.
        using CollectingLoggerFactory logs = new();
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.FailNextReplace();

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        Assert.Single(await env.RecordsAsync());
        CollectingLoggerFactory.LogEntry failed = Assert.Single(logs.Entries, e => e.EventId == 1606);
        Assert.Equal(LogLevel.Warning, failed.Level);
        AssertMentions(failed, "rotate", "transit/orders", nameof(StorageUnavailableException), "version 2", "unreferenced");
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1532), "write-failed");

        TransitKeyInfo retried = await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal(2, retried.LatestVersion);
        Assert.Equal(2, (await env.RecordsAsync()).Count);
        await AssertNoKeyBytesAsync(env, logs);
    }

    [Fact]
    public async Task Create_DocumentWriteFails_TheCheckInsertsTheDocumentAndKeepsTheRecord()
    {
        // The key document is still missing after the failed insert. Purging the record at once was unsafe (the insert
        // could still arrive), so the check inserts the document itself: the key exists, as if the write had taken effect.
        using CollectingLoggerFactory logs = new();
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "first", new TransitKeySettings(), Ct); // creates the root key
        metadata.FailNextInsert();

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));

        Assert.Equal(2, (await env.RecordsAsync()).Count);
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1606), "create", "version 1", ": committed");
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1532);
        Assert.Equal(1, (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!.LatestVersion);
    }

    [Fact]
    public async Task Rotate_DocumentWriteFailsAfterTakingEffect_KeepsTheCommittedRecord()
    {
        // A timeout can hide a write that the store applied: the record is then a committed version and must stay.
        using CollectingLoggerFactory logs = new();
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.FailNextReplace(afterWrite: true);

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        Assert.Equal(2, (await env.RecordsAsync()).Count);
        Assert.Equal(2, (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!.LatestVersion);
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1606), "version 2", ": referenced");
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1532);

        using KeyMaterial plaintext = KeyMaterial.CopyFrom(Encoding.UTF8.GetBytes("payload"));
        TransitItemResult encrypted = Assert.Single(await env.Transit.EncryptAsync(env.Client, env.Mount, "orders", [new TransitItem { Plaintext = plaintext }], null, Ct));
        Assert.StartsWith("vault:v2:", encrypted.Ciphertext, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rotate_DocumentWriteFailsAndCannotBeChecked_KeepsTheRecord()
    {
        // When the document cannot be read back, nobody knows whether the version was committed: the record stays.
        using CollectingLoggerFactory logs = new();
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(logs.CreateLogger<TransitService>(), metadata: metadata);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
        metadata.FailNextReplace();
        metadata.OnFailure = () => metadata.FailReads = true;

        await Assert.ThrowsAsync<StorageUnavailableException>(() => env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct));

        metadata.FailReads = false;
        Assert.Equal(2, (await env.RecordsAsync()).Count);
        AssertMentions(Assert.Single(logs.Entries, e => e.EventId == 1606), "version 2", ": unknown");
        Assert.DoesNotContain(logs.Entries, e => e.EventId == 1532);
    }

    [Fact]
    public async Task KeyLookup_FindsTheLiveGenerationBeyond10000Generations_WithFewReads()
    {
        // Each delete and re-create of a name adds a generation. The lookup read every generation and stopped at 10,000,
        // so a key created after that was never found again.
        const int Ended = 10_049;
        FailingMetadataStore metadata = new(new InMemoryMetadataStore());
        using Env env = new(metadata: metadata);
        await env.Transit.CreateKeyAsync(env.Client, env.Mount, "first", new TransitKeySettings(), Ct); // creates the root key
        GatewayNamespace ns = env.Fixture.Registry.GetNamespace(env.Fixture.Namespace);
        using (NamespaceKeys keys = (await NamespaceKeyring.LoadExistingAsync(ns, Ct))!)
        {
            string hash = MetadataLayout.TransitNameHash(keys, env.Mount.Path, "orders");
            for (int g = 1; g <= Ended; g++)
            {
                MetaKey key = MetadataLayout.TransitKeyKey(ns.Id, hash, g);
                TransitKeyDocument ended = new() { Revision = 2, Mount = env.Mount.Path, Name = "orders", Generation = g, Type = "aes256-gcm96", Deleted = true };
                Assert.NotNull(await metadata.TryInsertAsync(key, MetadataLayout.TransitDocument(keys, key, ended), Ct));
            }
        }

        metadata.ResetReads();
        Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct));
        Assert.InRange(metadata.Reads, 1, 40);

        Assert.True(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));
        Assert.Equal(2, (await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct)).LatestVersion);

        metadata.ResetReads();
        TransitKeyInfo? info = await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct);
        Assert.Equal(2, info!.LatestVersion);
        Assert.InRange(metadata.Reads, 1, 40);

        using (NamespaceKeys keys = (await NamespaceKeyring.LoadExistingAsync(ns, Ct))!)
        {
            MetaKey live = MetadataLayout.TransitKeyKey(ns.Id, MetadataLayout.TransitNameHash(keys, env.Mount.Path, "orders"), Ended + 1);
            Assert.NotNull(await metadata.GetAsync(live, Ct));
        }

        using KeyMaterial plaintext = KeyMaterial.CopyFrom(Encoding.UTF8.GetBytes("payload"));
        TransitItemResult encrypted = Assert.Single(await env.Transit.EncryptAsync(env.Client, env.Mount, "orders", [new TransitItem { Plaintext = plaintext }], null, Ct));
        TransitItemResult decrypted = Assert.Single(await env.Transit.DecryptAsync(env.Client, env.Mount, "orders", [new TransitItem { Ciphertext = encrypted.Ciphertext }], Ct));
        using (decrypted.Plaintext)
        {
            Assert.Equal("payload", Encoding.UTF8.GetString(decrypted.Plaintext!.Span));
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public async Task KeyLookup_FindsTheLiveGenerationAfterDeletes(int generations)
    {
        Env env = new(destroy: true);
        using (env)
        {
            for (int g = 1; g < generations; g++)
            {
                await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct);
                await env.Transit.ConfigureKeyAsync(env.Client, env.Mount, "orders", new TransitKeyConfigChange { DeletionAllowed = true }, Ct);
                await env.Transit.DeleteKeyAsync(env.Client, env.Mount, "orders", Ct);
                Assert.Null(await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct));
            }

            Assert.True(await env.Transit.CreateKeyAsync(env.Client, env.Mount, "orders", new TransitKeySettings(), Ct));
            for (int i = 0; i < generations; i++)
            {
                await env.Transit.RotateKeyAsync(env.Client, env.Mount, "orders", Ct);
            }

            Assert.Equal(generations + 1, (await env.Transit.ReadKeyAsync(env.Client, env.Mount, "orders", Ct))!.LatestVersion);
        }
    }

    private static void AssertMentions(CollectingLoggerFactory.LogEntry entry, params string[] parts)
        => Assert.All(parts, part => Assert.Contains(part, entry.Message, StringComparison.Ordinal));

    // No log entry contains any version's key material, as a whole or either half, raw, Base64 or hex.
    private static async Task AssertNoKeyBytesAsync(Env env, CollectingLoggerFactory logs)
    {
        IMaterialStore store = env.Fixture.Registry.GetNamespace(env.Fixture.Namespace).Material;
        List<string> forms = [];
        foreach (MaterialRecordInfo info in await env.RecordsAsync())
        {
            ProtectedRecord record = (await store.GetAsync(new MaterialPartition(env.Fixture.Namespace), info.Id, Ct))!;
            (_, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, null, env.Fixture.Protector, Ct);
            using (material)
            {
                foreach (byte[] bytes in new[] { material.Span.ToArray(), material.Span[..32].ToArray(), material.Span[32..].ToArray() })
                {
                    forms.AddRange([Encoding.Latin1.GetString(bytes), Convert.ToBase64String(bytes), Convert.ToHexString(bytes), Convert.ToHexStringLower(bytes)]);
                }
            }
        }

        Assert.NotEmpty(forms);
        foreach (CollectingLoggerFactory.LogEntry entry in logs.Entries)
        {
            foreach (string form in forms)
            {
                Assert.DoesNotContain(form, entry.Message, StringComparison.Ordinal);
            }
        }
    }

    private sealed class Env : IDisposable
    {
        public Env(ILogger<TransitService>? logger = null, IMetadataStore? metadata = null, IMaterialStore? material = null, int? maxVersions = null, bool destroy = false)
        {
            NamespaceOptions? options = destroy ? new NamespaceOptions { AllowDestroy = true, DestroyPolicy = new DestroyPolicy(DestroyMode.Purge, 0, 7) } : null;
            Fixture = new ServiceFixture(options, metadata: metadata, material: material);
            Transit = new TransitService(Fixture.Registry, Fixture.Clock, logger ?? NullLogger<TransitService>.Instance)
            {
                MaxVersions = maxVersions ?? TransitService.DefaultMaxVersions,
            };
            Client = Fixture.Client with { Permissions = destroy ? All | GatewayPermissions.Destroy : All };
        }

        public ServiceFixture Fixture { get; }

        public TransitService Transit { get; }

        public TransitMount Mount => Fixture.TransitMount;

        public GatewayPrincipal Client { get; }

        public async Task<List<MaterialRecordInfo>> RecordsAsync()
        {
            IMaterialStore store = Fixture.Registry.GetNamespace(Fixture.Namespace).Material;
            List<MaterialRecordInfo> records = [];
            await foreach (MaterialRecordInfo info in store.ListAsync(new MaterialPartition(Fixture.Namespace), Ct))
            {
                records.Add(info);
            }

            return records;
        }

        public void Dispose()
        {
            Transit.Dispose();
            Fixture.Dispose();
        }
    }

    // A metadata store that runs a concurrent change just before the next insert or replace, so that the caller's
    // compare-and-swap really loses.
    private sealed class RacingMetadataStore(IMetadataStore inner) : IMetadataStore
    {
        private Func<Task>? beforeNextInsert;
        private Func<Task>? beforeNextReplace;

        public void RunBeforeNextInsert(Func<Task> hook) => beforeNextInsert = hook;

        public void RunBeforeNextReplace(Func<Task> hook) => beforeNextReplace = hook;

        public MetadataStoreCapabilities Capabilities => inner.Capabilities;

        public async Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref beforeNextInsert, null) is { } hook)
            {
                await hook();
            }

            return await inner.TryInsertAsync(key, document, cancellationToken);
        }

        public Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken) => inner.GetAsync(key, cancellationToken);

        public async Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref beforeNextReplace, null) is { } hook)
            {
                await hook();
            }

            return await inner.TryReplaceAsync(key, document, expected, cancellationToken);
        }

        public IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
            => inner.QueryAsync(partition, filter, page, cancellationToken);
    }

    // A material store whose backend refuses deletions, as when it is unavailable.
    private sealed class NoDeletionMaterialStore(IMaterialStore inner) : IMaterialStore
    {
        public MaterialStoreCapabilities Capabilities => inner.Capabilities;

        public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
            => inner.PutAsync(partition, id, record, cancellationToken);

        public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.GetAsync(partition, id, cancellationToken);

        public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
            => throw new StorageUnavailableException("deletion refused by the test store");

        public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.CancelDeletionAsync(partition, id, cancellationToken);

        public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
            => inner.MarkDestroyedAsync(partition, id, cancellationToken);

        public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await foreach (MaterialRecordInfo info in inner.ListAsync(partition, cancellationToken))
            {
                yield return info;
            }
        }
    }
}
