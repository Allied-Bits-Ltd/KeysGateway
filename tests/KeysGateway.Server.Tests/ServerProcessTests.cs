using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

using KeysGateway.TestUtilities;

using Microsoft.Data.Sqlite;

namespace KeysGateway.Server.Tests;

/// <summary>
/// The server started as its own process, as a service manager starts it: the listeners it binds and its exit codes.
/// </summary>
public sealed partial class ServerProcessTests : IDisposable
{
    private const string DevKeyVariable = "KG_TEST_PROCESS_DEV_KEY";
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-process-" + Guid.NewGuid().ToString("N"));

    public ServerProcessTests() => Directory.CreateDirectory(dir);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Urls_and_http_ports_from_configuration_environment_or_command_line_add_no_listener()
    {
        // ASP.NET Core would listen on "urls" (appsettings, ASPNETCORE_URLS, --urls) and HTTP_PORTS; the gateway binds
        // only its own endpoints, so none of these may open a port.
        int[] ports = [FreePort(), FreePort(), FreePort(), FreePort(), FreePort()];
        JsonObject settings = Settings(material: null);
        settings["urls"] = $"http://127.0.0.1:{ports[0]}";
        settings["http_ports"] = ports[1].ToString(System.Globalization.CultureInfo.InvariantCulture);
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);

        using Process server = Start(
            ["--urls", $"http://127.0.0.1:{ports[2]}"],
            new Dictionary<string, string>
            {
                ["ASPNETCORE_URLS"] = $"http://127.0.0.1:{ports[3]}",
                ["ASPNETCORE_HTTP_PORTS"] = ports[4].ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["DOTNET_URLS"] = $"http://127.0.0.1:{ports[3]}",
            },
            out Output output);
        try
        {
            string started = await output.WaitForAsync("Application started", server, TimeSpan.FromSeconds(60));
            List<string> listening = [.. ListeningOn().Matches(started).Select(m => m.Groups["url"].Value)];
            string vault = Assert.Single(listening);
            Uri url = new(vault);
            Assert.Equal("127.0.0.1", url.Host);
            Assert.DoesNotContain(url.Port, ports);

            // The gateway's own endpoint serves; the others are closed.
            using (HttpClient http = new())
            {
                HttpResponseMessage live = await http.GetAsync(new Uri(url, "/health/live"), Ct);
                Assert.Equal(HttpStatusCode.OK, live.StatusCode);
            }

            foreach (int port in ports)
            {
                using TcpClient client = new();
                await Assert.ThrowsAnyAsync<SocketException>(() => client.ConnectAsync(IPAddress.Loopback, port, Ct).AsTask());
            }
        }
        finally
        {
            Stop(server);
        }
    }

    [Fact]
    public async Task Startup_result_never_changes_exit_code()
    {
        // A refused licence key is reported (event 7302), and the gateway starts and serves as without one.
        const string KeyText = "KGTEST-NOT-A-LICENSE-KEY-7f3a9c";
        await File.WriteAllTextAsync(Path.Combine(dir, "license.key"), KeyText, Ct);
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), Settings(material: null).ToJsonString(), Ct);

        using (Process server = Start([], new Dictionary<string, string>(), out Output output))
        {
            try
            {
                string started = await output.WaitForAsync("Application started", server, TimeSpan.FromSeconds(60));
                Assert.Matches(@"warn: KeysGateway\.Server\.LicenseMonitor\[7302\]", started);
                Assert.Contains("(corrupted, detail", started, StringComparison.Ordinal);
                Assert.DoesNotContain(KeyText, started, StringComparison.Ordinal);
                Uri url = new(Assert.Single(ListeningOn().Matches(started)).Groups["url"].Value);
                using HttpClient http = new();
                HttpResponseMessage live = await http.GetAsync(new Uri(url, "/health/live"), Ct);
                Assert.Equal(HttpStatusCode.OK, live.StatusCode);
            }
            finally
            {
                Stop(server);
            }
        }

        // A start-up that fails later still reports the licence, and exits with the code of its own failure.
        JsonObject invalid = Settings(material: null);
        invalid["KeysGateway"]!["Namespaces"]!["pg-a"]!["Backend"] = "missing";
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), invalid.ToJsonString(), Ct);
        (int code, string all) = await RunToEndAsync();
        Assert.True(code == HostExit.InvalidConfiguration, all);
        Assert.Contains("[7302]", all, StringComparison.Ordinal);
        Assert.DoesNotContain(KeyText, all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_bare_license_command_with_the_wrappers_content_root_prints_the_usage()
    {
        // The Linux wrapper appends --contentRoot to every command.
        using Process server = Start(["license"], new Dictionary<string, string>(), out Output output, contentRootLast: true);
        try
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));
            await server.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            Stop(server);
        }

        await server.WaitForExitAsync(Ct);
        Assert.Equal(LicenseCommands.Usage, server.ExitCode);
        Assert.Contains("license check [--contentRoot <dir>]", output.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("Unknown license command", output.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_corrupt_database_exits_with_1_and_a_locked_one_with_75_without_a_stack_trace()
    {
        string material = Path.Combine(dir, "material.db");
        JsonObject settings = Settings(material);
        settings["Logging"] = new JsonObject { ["File"] = new JsonObject { ["Path"] = "gateway.log" } };
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);

        // Not a database: a configuration error, which systemd does not restart on (RestartPreventExitStatus=1).
        await File.WriteAllTextAsync(material, new string('x', 8192), Ct);
        (int code, string all) = await RunToEndAsync();
        Assert.True(code == HostExit.InvalidConfiguration, all);
        Assert.Contains("Invalid KeysGateway configuration:", all, StringComparison.Ordinal);
        Assert.Contains("Backends:local:Store: cannot open the SQLite database: SQLite error 26 (file is not a database)", all, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", all, StringComparison.Ordinal);
        Assert.DoesNotContain("Unhandled exception", all, StringComparison.Ordinal);
        string log = await File.ReadAllTextAsync(Path.Combine(dir, "gateway.log"), Ct);
        Assert.Matches(@"\[6033\] KeysGateway could not start \(exit code 1\): Backends:local:Store: cannot open the SQLite database: SQLite error 26", log);

        // Held by another process: the next start may succeed, so the exit code is one that systemd restarts on.
        File.Delete(material);
        await using (SqliteConnection holder = new(new SqliteConnectionStringBuilder { DataSource = material, Pooling = false }.ToString()))
        {
            await holder.OpenAsync(Ct);
            await using (SqliteCommand lockIt = holder.CreateCommand())
            {
                lockIt.CommandText = "PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE; CREATE TABLE held (a INTEGER);";
                await lockIt.ExecuteNonQueryAsync(Ct);
            }

            (code, all) = await RunToEndAsync();
        }

        Assert.True(code == HostExit.StartupFailed, all);
        Assert.Contains("KeysGateway could not start; a later start may succeed", all, StringComparison.Ordinal);
        Assert.Contains("SQLite error 5 (", all, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", all, StringComparison.Ordinal);
        log = await File.ReadAllTextAsync(Path.Combine(dir, "gateway.log"), Ct);
        Assert.Contains("[6033] KeysGateway could not start (exit code 75)", log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_listener_port_in_use_exits_with_75_and_a_critical_event_without_a_stack_trace()
    {
        // Another process holds the Vault port. The start fails; the next start may succeed once the port is free, so
        // the exit code is one that the service managers restart on, and the failure is an event, not a crash.
        using TcpListener holder = new(IPAddress.Loopback, 0);
        holder.Start();
        int port = ((IPEndPoint)holder.LocalEndpoint).Port;
        JsonObject settings = Settings(material: null);
        settings["KeysGateway"]!["Vault"]!["Url"] = $"http://127.0.0.1:{port}";
        settings["Logging"] = new JsonObject { ["File"] = new JsonObject { ["Path"] = "gateway.log" } };
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);

        (int code, string all, string error) = await RunToEndWithErrorAsync();
        Assert.True(code == HostExit.StartupFailed, all);
        Assert.Contains("KeysGateway could not start (address-in-use, IOException)", error, StringComparison.Ordinal);
        Assert.Contains($"127.0.0.1:{port}", error, StringComparison.Ordinal);
        Assert.Contains("exit code 75", error, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", error, StringComparison.Ordinal);
        Assert.DoesNotContain("Unhandled exception", all, StringComparison.Ordinal);

        string log = await File.ReadAllTextAsync(Path.Combine(dir, "gateway.log"), Ct);
        Assert.Matches(@"crit KeysGateway\.Server\.HostExit\[6060\] KeysGateway could not start \(address-in-use, IOException\): .*127\.0\.0\.1:" + port + @".* exit code 75\.", log);
    }

    [Fact]
    public async Task A_kmip_port_in_use_exits_with_70_without_an_unhandled_exception()
    {
        // Another process holds the KMIP port. When the KMIP listener failed before the host had finished starting, the
        // start was cancelled and the OperationCanceledException ended the process as an unhandled exception instead of
        // exit code 70.
        using TcpListener holder = new(IPAddress.Loopback, 0);
        holder.Start();
        int port = ((IPEndPoint)holder.LocalEndpoint).Port;
        using (TestPki pki = TestPki.Create())
        {
            using System.Security.Cryptography.X509Certificates.X509Certificate2 server = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
            pki.ExportPem(dir, new Dictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2> { ["server"] = server });
        }

        JsonObject settings = Settings(material: null);
        settings["KeysGateway"]!["Kmip"] = new JsonObject
        {
            ["Enabled"] = true,
            ["Address"] = "127.0.0.1",
            ["Port"] = port,
            ["CertificatePath"] = Path.Combine(dir, "server.pem"),
            ["CertificateKeyPath"] = Path.Combine(dir, "server.key"),
            ["TrustedClientCaPaths"] = new JsonArray(Path.Combine(dir, "ca.pem")),
            ["ClientRules"] = new JsonArray(new JsonObject { ["Name"] = "pg", ["Namespace"] = "pg-a", ["SubjectCommonName"] = "pg-tde-1" }),
        };
        settings["Logging"] = new JsonObject { ["File"] = new JsonObject { ["Path"] = "gateway.log" } };
        await File.WriteAllTextAsync(Path.Combine(dir, "appsettings.json"), settings.ToJsonString(), Ct);

        (int code, string all, string error) = await RunToEndWithErrorAsync();
        Assert.True(code == HostExit.BackgroundServiceFailed, all);
        Assert.DoesNotContain("Unhandled exception", all, StringComparison.Ordinal);
        Assert.DoesNotContain("could not start", error, StringComparison.Ordinal); // not a failed start of the host itself
        Assert.DoesNotContain("   at ", error, StringComparison.Ordinal);

        // Whether the listener fails before or after the host has finished starting depends on timing; either way the
        // exit code is 70, and a failure during start-up is reported as event 6063 (the in-process test makes it happen
        // during start-up every time).
        string log = await File.ReadAllTextAsync(Path.Combine(dir, "gateway.log"), Ct);
        Assert.Contains("BackgroundService failed", log, StringComparison.Ordinal);
        Assert.DoesNotContain("[6063] KeysGateway stopped while it was starting (stop-requested)", log, StringComparison.Ordinal);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        for (int attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                Directory.Delete(dir, recursive: true);
                return;
            }
            catch (IOException)
            {
                Thread.Sleep(250); // a killed server may still hold a file for a moment
            }
        }

        Directory.Delete(dir, recursive: true);
    }

    [GeneratedRegex(@"Now listening on: (?<url>\S+)", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ListeningOn();

    private static int FreePort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static void Stop(Process server)
    {
        if (!server.HasExited)
        {
            server.Kill(entireProcessTree: true);
            server.WaitForExit(10_000);
        }
    }

    private async Task<(int Code, string Output)> RunToEndAsync()
    {
        (int code, string all, _) = await RunToEndWithErrorAsync();
        return (code, all);
    }

    private async Task<(int Code, string Output, string Error)> RunToEndWithErrorAsync()
    {
        using Process server = Start([], new Dictionary<string, string>(), out Output output);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(90));
        try
        {
            await server.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            Stop(server);
        }

        await server.WaitForExitAsync(Ct); // also waits for the end of the redirected output
        return (server.ExitCode, output.Text, output.ErrorText);
    }

    private static JsonObject Settings(string? material) => new()
    {
        ["KeysGateway"] = new JsonObject
        {
            ["Mode"] = "Development",
            ["MetadataStores"] = new JsonObject { ["meta"] = new JsonObject { ["Type"] = "InMemory" } },
            ["Backends"] = new JsonObject
            {
                ["local"] = new JsonObject
                {
                    ["Store"] = material is null
                        ? new JsonObject { ["Type"] = "InMemory" }
                        : new JsonObject { ["Type"] = "SqliteMaterial", ["Path"] = material, ["AcknowledgeSingleCopy"] = true },
                    ["Protector"] = new JsonObject { ["Type"] = "Development", ["DevelopmentKeyEnvironmentVariable"] = DevKeyVariable },
                },
            },
            ["Namespaces"] = new JsonObject { ["pg-a"] = new JsonObject { ["Backend"] = "local", ["MetadataStore"] = "meta" } },
            ["Kmip"] = new JsonObject { ["Enabled"] = false },
            ["Vault"] = new JsonObject { ["Enabled"] = true, ["Url"] = "http://127.0.0.1:0" },
        },
    };

    private Process Start(IEnumerable<string> args, Dictionary<string, string> environment, out Output output, bool contentRootLast = false)
    {
        string serverDll = Path.Combine(AppContext.BaseDirectory, "KeysGateway.Server.dll");
        ProcessStartInfo start = new(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host && File.Exists(host) ? host : "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = dir,
        };
        start.ArgumentList.Add(serverDll);
        if (!contentRootLast)
        {
            start.ArgumentList.Add("--contentRoot");
            start.ArgumentList.Add(dir);
        }

        foreach (string arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        if (contentRootLast)
        {
            start.ArgumentList.Add("--contentRoot");
            start.ArgumentList.Add(dir);
        }

        // Only what the test sets: no listener or environment settings of the machine running the tests.
        foreach (string name in start.Environment.Keys.Where(k => k.StartsWith("ASPNETCORE_", StringComparison.OrdinalIgnoreCase) || k.StartsWith("DOTNET_URLS", StringComparison.OrdinalIgnoreCase) || k.StartsWith("KeysGateway", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            start.Environment.Remove(name);
        }

        start.Environment[DevKeyVariable] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i * 13)).ToArray());
        start.Environment["KEYSGATEWAY_TOKEN_PEPPER"] = Convert.ToBase64String(new byte[32]);
        start.Environment["Logging__Console__FormatterName"] = "simple";
        foreach ((string name, string value) in environment)
        {
            start.Environment[name] = value;
        }

        Process process = Process.Start(start)!;
        output = new Output();
        Output collector = output;
        process.OutputDataReceived += (_, e) => collector.Add(e.Data);
        process.ErrorDataReceived += (_, e) => collector.Add(e.Data, error: true);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    /// <summary>The standard output and error of a server process, as they arrive.</summary>
    private sealed class Output
    {
        private readonly System.Text.StringBuilder text = new();
        private readonly System.Text.StringBuilder errorText = new();
        private readonly Lock gate = new();

        /// <summary>Gets the standard error alone.</summary>
        public string ErrorText
        {
            get
            {
                lock (gate)
                {
                    return errorText.ToString();
                }
            }
        }

        public string Text
        {
            get
            {
                lock (gate)
                {
                    return text.ToString();
                }
            }
        }

        public void Add(string? line, bool error = false)
        {
            if (line is null)
            {
                return;
            }

            lock (gate)
            {
                text.AppendLine(line);
                if (error)
                {
                    errorText.AppendLine(line);
                }
            }
        }

        public async Task<string> WaitForAsync(string marker, Process process, TimeSpan timeout)
        {
            long start = Stopwatch.GetTimestamp();
            while (!Text.Contains(marker, StringComparison.Ordinal))
            {
                if (process.HasExited || Stopwatch.GetElapsedTime(start) > timeout)
                {
                    Assert.Fail($"The server did not log '{marker}' (exited: {process.HasExited}):{Environment.NewLine}{Text}");
                }

                await Task.Delay(100, Ct);
            }

            return Text;
        }
    }
}
