using System.Text;
using System.Text.Json;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Server.Admin;
using KeysGateway.Server.Configuration;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Server.Tests;

/// <summary>The <c>admin</c> commands end to end over SQLite metadata and material stores.</summary>
public sealed class AdminCommandsTests : IDisposable
{
    private const string DevKeyVariable = "KG_TEST_ADMIN_DEV_KEY";
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-admin-" + Guid.NewGuid().ToString("N"));
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal) { [DevKeyVariable] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i * 7)).ToArray()) };

    public AdminCommandsTests() => Directory.CreateDirectory(dir);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Backup_check_and_rebuild_after_losing_the_metadata_store()
    {
        string metaPath = Path.Combine(dir, "meta.db");
        (string keyUid, byte[] keyBytes) = await PopulateAsync(Config(metaPath));

        // backup
        (int code, string output, _) = await RunAsync(Config(metaPath), "backup", "--out", Path.Combine(dir, "backups"));
        Assert.Equal(AdminCommands.Ok, code);
        Assert.True(Directory.GetFiles(Path.Combine(dir, "backups"), "admin-metadata-meta-*.db").Length == 1, output + string.Join(",", Directory.GetFiles(Path.Combine(dir, "backups"))));
        Assert.Single(Directory.GetFiles(Path.Combine(dir, "backups"), "admin-material-local-*.db"));
        Assert.Contains("backed up to", output, StringComparison.Ordinal);

        // check: a healthy store
        (code, output, _) = await RunAsync(Config(metaPath), "check", "--deep", "--json", Path.Combine(dir, "check.json"));
        Assert.True(code == AdminCommands.Ok, output);
        Assert.Contains("verified: 0 errors, 0 warnings", output, StringComparison.Ordinal);
        Assert.Equal("pg-a", JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(dir, "check.json"), Ct)).RootElement[0].GetProperty("Namespace").GetString());
        string originalCheck = CheckValueIn(output, "root key check value ");
        Assert.Contains("(not pinned", output, StringComparison.Ordinal);
        (code, output, _) = await RunAsync(Pinned(Config(metaPath), originalCheck), "check");
        Assert.True(code == AdminCommands.Ok, output);
        Assert.Contains($"root key check value {originalCheck} (pinned)", output, StringComparison.Ordinal);

        // Lose the metadata store, then rebuild it from the material store into a new file. The rebuild creates a new
        // root key on purpose, so the old pin does not stop it; it reports the new check value.
        DeleteDatabase(metaPath);
        string rebuilt = Path.Combine(dir, "meta-rebuilt.db");
        (code, output, string error) = await RunAsync(Pinned(Config(Path.Combine(dir, "scratch.db")), originalCheck), "rebuild-metadata", "--namespace", "pg-a", "--target", rebuilt, "--listing-delay", "0");
        Assert.True(code == AdminCommands.Ok, output + error);
        Assert.Contains("2 objects and 1 KV secret recovered", output, StringComparison.Ordinal);
        string rebuiltCheck = CheckValueIn(output, "Its check value is ");
        Assert.NotEqual(originalCheck, rebuiltCheck);

        // The old pin no longer matches; the new one does.
        (code, output, _) = await RunAsync(Pinned(Config(rebuilt), originalCheck), "check");
        Assert.Equal(AdminCommands.Failed, code);
        Assert.Contains("ROOT_KEY_UNUSABLE", output, StringComparison.Ordinal);
        (code, output, _) = await RunAsync(Pinned(Config(rebuilt), rebuiltCheck), "check");
        Assert.True(code == AdminCommands.Ok, output);
        using (JsonDocument report = JsonDocument.Parse(await File.ReadAllTextAsync(rebuilt + ".rebuild-report.json", Ct)))
        {
            Assert.Equal(2, report.RootElement.GetProperty("Objects").GetArrayLength());
        }

        // The gateway configured with the rebuilt file sees the same key, byte for byte, and the check passes.
        (code, output, _) = await RunAsync(Config(rebuilt), "check", "--deep");
        Assert.True(code == AdminCommands.Ok, output);
        Assert.Contains("2 recovered", output, StringComparison.Ordinal);

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(rebuilt), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            using ManagedObjectService service = new(runtime.Registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
            GatewayPrincipal principal = new("t", NamespaceId.Parse("pg-a"), GatewayPermissions.DatabaseClient, "test");
            LocateResult found = await service.LocateAsync(principal, new LocateQuery { Name = "pg_tde_principal_1" }, Ct);
            Assert.Equal(keyUid, Assert.Single(found.Ids).Value);
            using ManagedObjectWithMaterial got = await service.GetAsync(principal, keyUid, Ct);
            Assert.True(got.Material.Span.SequenceEqual(keyBytes));
        }
        finally
        {
            Dispose(runtime);
        }
    }

    [Fact]
    public async Task Usage_errors_exit_with_code_2()
    {
        string metaPath = Path.Combine(dir, "meta.db");
        Assert.Equal(AdminCommands.Usage, (await RunAsync(Config(metaPath))).Code);
        Assert.Equal(AdminCommands.Usage, (await RunAsync(Config(metaPath), "frobnicate")).Code);
        Assert.Equal(AdminCommands.Usage, (await RunAsync(Config(metaPath), "backup")).Code);
        Assert.Equal(AdminCommands.Usage, (await RunAsync(Config(metaPath), "check", "--bogus", "x")).Code);
        Assert.Equal(AdminCommands.Usage, (await RunAsync(Config(metaPath), "check", "--namespace", "nope")).Code);
        (int code, _, string error) = await RunAsync(Config(metaPath), "rebuild-metadata", "--namespace", "pg-a", "--target", metaPath);
        Assert.Equal(AdminCommands.Usage, code);
        Assert.Contains("configured metadata store", error, StringComparison.Ordinal);
        Assert.Equal(AdminCommands.Ok, (await RunAsync(Config(metaPath), "help")).Code);
    }

    [Fact]
    public async Task A_rebuild_that_resets_a_transit_minimum_decryption_version_says_so_and_exits_with_3()
    {
        string metaPath = Path.Combine(dir, "meta.db");
        await PopulateAsync(Config(metaPath));
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(metaPath), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            TransitService transit = new(runtime.Registry, TimeProvider.System, NullLogger<TransitService>.Instance);
            GatewayPrincipal principal = new("t", NamespaceId.Parse("pg-a"), GatewayPermissions.Create | GatewayPermissions.Lifecycle, "test");
            TransitMount mount = new("transit", NamespaceId.Parse("pg-a"));
            await transit.CreateKeyAsync(principal, mount, "orders", new TransitKeySettings(), Ct);
            await transit.RotateKeyAsync(principal, mount, "orders", Ct);
        }
        finally
        {
            Dispose(runtime);
        }

        DeleteDatabase(metaPath);
        string rebuilt = Path.Combine(dir, "meta-rebuilt.db");
        (int code, string output, string error) = await RunAsync(Config(Path.Combine(dir, "scratch.db")), "rebuild-metadata", "--namespace", "pg-a", "--target", rebuilt, "--listing-delay", "0");

        Assert.True(code == AdminCommands.Review, output + error);
        Assert.Contains("1 Transit key was restored with min_decryption_version 1", output, StringComparison.Ordinal);
        using JsonDocument report = JsonDocument.Parse(await File.ReadAllTextAsync(rebuilt + ".rebuild-report.json", Ct));
        Assert.Equal("transit/orders", report.RootElement.GetProperty("Warnings")[0].GetProperty("Subject").GetString());
    }

    [Fact]
    public async Task Check_reports_warnings_with_exit_code_3_and_errors_with_exit_code_1()
    {
        string metaPath = Path.Combine(dir, "meta.db");
        await PopulateAsync(Config(metaPath));

        // An orphaned material record (warning).
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config(metaPath), env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            await runtime.MaterialStores["local"].PutAsync(new Storage.MaterialPartition(NamespaceId.Parse("pg-a")), MaterialRecordId.New(), new Storage.ProtectedRecord(1, new byte[] { 9 }), Ct);
        }
        finally
        {
            Dispose(runtime);
        }

        (int code, string output, _) = await RunAsync(Config(metaPath), "check");
        Assert.True(code == AdminCommands.Review, output);
        Assert.Contains("MATERIAL_ORPHANED", output, StringComparison.Ordinal);

        // A different KEK cannot unwrap the namespace root key (error).
        env[DevKeyVariable] = Convert.ToBase64String(new byte[32]);
        (code, output, _) = await RunAsync(Config(metaPath), "check");
        Assert.True(code == AdminCommands.Failed, output);
        Assert.Contains("ROOT_KEY_UNUSABLE", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admin_commands_log_to_syslog_at_the_default_level_and_never_open_the_gateways_log_file()
    {
        // The gateway keeps its log file open while it runs; an admin command run at the same time (perhaps as
        // another user) must not write into it or roll it over. Its events go to the console, syslog and Event Log.
        string metaPath = Path.Combine(dir, "meta.db");
        await PopulateAsync(Config(metaPath));
        using System.Net.Sockets.UdpClient syslog = new(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        int port = ((System.Net.IPEndPoint)syslog.Client.LocalEndPoint!).Port;
        System.Text.Json.Nodes.JsonObject settings = new()
        {
            [GatewayConfiguration.SectionName] = JsonSerializer.SerializeToNode(Config(metaPath)),
            ["Logging"] = new System.Text.Json.Nodes.JsonObject
            {
                // The default level: the start and the outcome of a command are Information.
                ["LogLevel"] = new System.Text.Json.Nodes.JsonObject { ["Default"] = "Information" },
                ["Console"] = new System.Text.Json.Nodes.JsonObject { ["LogLevel"] = new System.Text.Json.Nodes.JsonObject { ["Default"] = "None" } }, // keep the test output quiet
                ["File"] = new System.Text.Json.Nodes.JsonObject { ["Path"] = "gateway.log" },
                ["Syslog"] = new System.Text.Json.Nodes.JsonObject { ["Enabled"] = true, ["Transport"] = "Udp", ["Host"] = "127.0.0.1", ["Port"] = port },
            },
        };
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);

        using StringWriter output = new();
        using StringWriter error = new();
        int code = await AdminHost.RunAsync(["--contentRoot", dir], ["backup", "--out", Path.Combine(dir, "backups")], null, env.GetValueOrDefault, output, error, Ct);
        Assert.True(code == AdminCommands.Ok, error.ToString());
        Assert.False(File.Exists(Path.Combine(dir, "gateway.log")), "an admin command opened the gateway's log file");

        // The host is gone: the syslog provider has sent what it held when the command ended.
        List<string> received = [];
        using CancellationTokenSource wait = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        wait.CancelAfter(TimeSpan.FromSeconds(10));
        while (!received.Any(m => m.Contains("Admin command backup finished with exit code 0", StringComparison.Ordinal)))
        {
            System.Net.Sockets.UdpReceiveResult datagram = await syslog.ReceiveAsync(wait.Token);
            received.Add(Encoding.UTF8.GetString(datagram.Buffer));
        }

        string started = Assert.Single(received, m => m.Contains("Admin command backup started", StringComparison.Ordinal));
        Assert.Contains(" 5380 ", started, StringComparison.Ordinal);
        Assert.Contains(received, m => m.Contains(" 5381 ", StringComparison.Ordinal));
        Assert.All(received, m => Assert.DoesNotContain(env[DevKeyVariable], m, StringComparison.Ordinal));

        // Invalid syslog settings stop the command as they stop the server; the log file settings are not the admin
        // commands' concern.
        settings["Logging"]!["File"]!["RetainedFiles"] = -1;
        settings["Logging"]!["Syslog"]!["Port"] = -1;
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);
        using StringWriter refused = new();
        Assert.Equal(ConfigCommands.Invalid, await AdminHost.RunAsync(["--contentRoot", dir], ["check"], null, env.GetValueOrDefault, output, refused, Ct));
        Assert.Contains("Port", refused.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("RetainedFiles", refused.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(dir, "gateway.log")));
    }

    [Fact]
    public async Task The_start_and_the_outcome_of_an_admin_command_are_information_events()
    {
        string metaPath = Path.Combine(dir, "meta.db");
        await PopulateAsync(Config(metaPath));
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        using StringWriter output = new();
        using StringWriter error = new();
        int code = await AdminCommands.RunAsync(["backup", "--out", Path.Combine(dir, "backups")], Config(metaPath), env.GetValueOrDefault, output, error, logs, Ct);
        Assert.True(code == AdminCommands.Ok, error.ToString());

        KeysGateway.TestUtilities.CollectingLoggerFactory.LogEntry started = Assert.Single(logs.Entries, e => e.EventId == 5380);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Information, started.Level);
        Assert.Contains("backup", started.Message, StringComparison.Ordinal);
        Assert.Contains("--out", started.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Path.Combine(dir, "backups"), started.Message, StringComparison.Ordinal); // option names only
        KeysGateway.TestUtilities.CollectingLoggerFactory.LogEntry finished = Assert.Single(logs.Entries, e => e.EventId == 5381);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Information, finished.Level);
        Assert.Contains("exit code 0", finished.Message, StringComparison.Ordinal);
        Assert.All(logs.Entries, e => Assert.DoesNotContain(env[DevKeyVariable], e.Message, StringComparison.Ordinal));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(dir, recursive: true);
    }

    private static void Dispose(GatewayRuntime runtime)
    {
        foreach (IDisposable d in runtime.Disposables)
        {
            d.Dispose();
        }
    }

    private static void DeleteDatabase(string path)
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (string suffix in new[] { string.Empty, "-wal", "-shm" })
        {
            File.Delete(path + suffix);
        }
    }

    private async Task<(string Uid, byte[] Bytes)> PopulateAsync(GatewayConfiguration config)
    {
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        try
        {
            NamespaceId ns = NamespaceId.Parse("pg-a");
            GatewayPrincipal admin = new("admin", ns, GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle, "test");
            using ManagedObjectService service = new(runtime.Registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
            byte[] bytes = [.. Enumerable.Range(0, 32).Select(i => (byte)(200 - i))];
            ManagedObject key = await service.RegisterAsync(admin, new RegisterRequest
            {
                Kind = ManagedObjectKind.SymmetricKey,
                Material = KeyMaterial.CopyFrom(bytes),
                Algorithm = "AES",
                LengthBits = 256,
                Names = ["pg_tde_principal_1"],
            }, Ct);
            await service.CreateAsync(admin, new CreateKeyRequest { Algorithm = "AES", LengthBits = 128, Names = ["server-key"] }, Ct);

            using KvService kv = new(runtime.Registry, TimeProvider.System, NullLogger<KvService>.Instance);
            await kv.WriteAsync(admin, new KvMount("tde", ns, KvWritePolicy.WriteOnce), "global-key", Encoding.UTF8.GetBytes("{\"key\":\"AAAA\"}"), null, Ct);
            return (key.Uid, bytes);
        }
        finally
        {
            Dispose(runtime);
        }
    }

    private async Task<(int Code, string Output, string Error)> RunAsync(GatewayConfiguration config, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = await AdminCommands.RunAsync(args, config, env.GetValueOrDefault, output, error, NullLoggerFactory.Instance, Ct);
        return (code, output.ToString(), error.ToString());
    }

    private static GatewayConfiguration Pinned(GatewayConfiguration config, string check)
    {
        config.Namespaces["pg-a"].RootKeyCheck = check;
        return config;
    }

    private static string CheckValueIn(string output, string marker)
    {
        int at = output.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(at >= 0, output);
        return output.Substring(at + marker.Length, 32);
    }

    private GatewayConfiguration Config(string metadataPath)
    {
        GatewayConfiguration config = new() { Mode = "Development" };
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "Sqlite", Path = metadataPath };
        config.Backends["local"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(dir, "material.db"), AcknowledgeSingleCopy = true },
            Protector = new ProtectorConfiguration { Type = "Development", DevelopmentKeyEnvironmentVariable = DevKeyVariable },
        };
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "local", MetadataStore = "meta" };
        config.Kmip.Enabled = false;
        config.Vault.Enabled = false;
        return config;
    }
}
