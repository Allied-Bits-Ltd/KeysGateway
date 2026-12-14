using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.TestUtilities;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Vault.Tests.Interop;

/// <summary>
/// Drives the Vault-compatible API over HTTPS with real Vault clients (test tools, never dependencies): the HashiCorp
/// <c>vault</c> CLI, the OpenBao <c>bao</c> CLI, hvac and VaultSharp. Each client runs the same 21-step KV v2 scenario
/// that also passes against reference HashiCorp Vault and OpenBao dev servers (interop/vault-clients/README.md); here it
/// also checks the gateway's write-once mount. Each client also runs a Transit scenario on the mount <c>transit</c>,
/// which passes unchanged against both reference servers too. The response diff compares raw responses with both
/// reference servers.
/// </summary>
/// <remarks>
/// Opt-in. Without the environment variables below, each case is reported as skipped (not executed), never as passed:
/// <list type="bullet">
/// <item><c>KEYSGATEWAY_VAULT_PYTHON</c>: Python with hvac (interop/vault-clients/.venv), for hvac and the CLI driver;</item>
/// <item><c>KEYSGATEWAY_BAO</c>: the <c>bao</c> executable (OpenBao CLI and reference server);</item>
/// <item><c>KEYSGATEWAY_VAULT</c>: the HashiCorp <c>vault</c> executable (CLI and reference server);</item>
/// <item><c>KEYSGATEWAY_VAULTSHARP_CLIENT</c>: the built interop/vaultsharp tool.</item>
/// </list>
/// </remarks>
public sealed class VaultClientInteropTests
{
    private const int Steps = 21;

    private static readonly Dictionary<string, int> TransitSteps = new(StringComparer.Ordinal)
    {
        ["hvac"] = 24,
        ["bao"] = 19,
        ["vault-cli"] = 19,
        ["vaultsharp"] = 19,
    };

    private static string Interop(params string[] parts)
        => Path.GetFullPath(Path.Combine([AppContext.BaseDirectory, "..", "..", "..", "..", "..", "interop", .. parts]));

    [Theory]
    [InlineData("hvac")]
    [InlineData("bao")]
    [InlineData("vault-cli")]
    [InlineData("vaultsharp")]
    public async Task Vault_client_runs_the_kv_v2_scenario_over_https(string client)
    {
        string[] lines = await RunClientAsync(client, "kv", $"vault-{client}.json");
        Assert.Equal(Steps, lines.Count(l => l.Contains("\"passed\": true", StringComparison.Ordinal) || l.Contains("\"passed\":true", StringComparison.Ordinal)) - 1);
        Assert.DoesNotContain(lines, l => l.Contains("\"skipped\"", StringComparison.Ordinal) && !l.Contains("\"summary\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("hvac")]
    [InlineData("bao")]
    [InlineData("vault-cli")]
    [InlineData("vaultsharp")]
    public async Task Vault_client_runs_the_transit_scenario_over_https(string client)
    {
        string[] lines = await RunClientAsync(client, "transit", $"vault-transit-{client}.json");
        Assert.DoesNotContain(lines, l => l.Contains("\"passed\": false", StringComparison.Ordinal) || l.Contains("\"passed\":false", StringComparison.Ordinal));
        Assert.Equal(TransitSteps[client], lines.Count(l => l.Contains("\"passed\": true", StringComparison.Ordinal) || l.Contains("\"passed\":true", StringComparison.Ordinal)) - 1);
    }

    /// <summary>Runs one client's scenario against a fresh gateway and returns its output lines (exit code 0 asserted).</summary>
    private static async Task<string[]> RunClientAsync(string client, string scenario, string reportName)
    {
        string? python = Environment.GetEnvironmentVariable("KEYSGATEWAY_VAULT_PYTHON");
        string? bao = Environment.GetEnvironmentVariable("KEYSGATEWAY_BAO");
        string? vault = Environment.GetEnvironmentVariable("KEYSGATEWAY_VAULT");
        string? vaultSharp = Environment.GetEnvironmentVariable("KEYSGATEWAY_VAULTSHARP_CLIENT");
        bool transit = scenario == "transit";
        string cliScript = transit ? "transit_cli_interop.py" : "bao_cli_interop.py";
        (string? exe, string[] prefixArgs, string missing) = client switch
        {
            "hvac" => (python, [Interop("vault-clients", transit ? "transit_hvac_interop.py" : "hvac_interop.py")], "KEYSGATEWAY_VAULT_PYTHON"),
            "bao" => (bao is null ? null : python, [Interop("vault-clients", cliScript), "--bao", bao ?? string.Empty], "KEYSGATEWAY_VAULT_PYTHON / KEYSGATEWAY_BAO"),
            "vault-cli" => (vault is null ? null : python, [Interop("vault-clients", cliScript), "--bao", vault ?? string.Empty, "--prefix", "vcli"], "KEYSGATEWAY_VAULT_PYTHON / KEYSGATEWAY_VAULT"),
            _ => (vaultSharp, transit ? ["--scenario", "transit"] : Array.Empty<string>(), "KEYSGATEWAY_VAULTSHARP_CLIENT"),
        };
        if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
        {
            Assert.Skip($"Not executed: {missing} is not set.");
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        await using GatewayVaultHost host = await GatewayVaultHost.StartAsync(ct);
        ProcessStartInfo start = new(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        if (client is "hvac" or "bao" or "vault-cli")
        {
            start.ArgumentList.Add("-I");
        }

        foreach (string a in (string[])[.. prefixArgs, "--addr", host.Address, "--cacert", host.CaPath, "--target", "gateway"])
        {
            start.ArgumentList.Add(a);
        }

        // Tokens go through the environment, never the command line.
        start.Environment["KG_VAULT_TOKEN"] = host.AdminToken;
        start.Environment["KG_VAULT_SCOPED_TOKEN"] = host.ScopedToken;

        using Process process = Process.Start(start)!;
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(ct);
        Task<string> stderr = process.StandardError.ReadToEndAsync(ct);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // The vault CLI can take a minute per call on a slow machine; the Transit scenario makes about 30 calls.
        timeout.CancelAfter(TimeSpan.FromMinutes(transit ? 10 : 3));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            KillProcessTree(process);
        }

        string output = await stdout;
        TestContext.Current.SendDiagnosticMessage(output);
        if (Environment.GetEnvironmentVariable("KEYSGATEWAY_INTEROP_REPORT_DIR") is { Length: > 0 } reportDir)
        {
            Directory.CreateDirectory(reportDir);
            await File.WriteAllTextAsync(Path.Combine(reportDir, reportName), output, ct);
        }

        Assert.DoesNotContain(host.AdminToken, output, StringComparison.Ordinal);
        Assert.True(process.ExitCode == 0, output + Environment.NewLine + await stderr);
        return output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>Stops a client that is still running (it timed out or the test was cancelled), with its child processes.</summary>
    /// <param name="process">The client process.</param>
    private static void KillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // It exited in the meantime.
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or NotSupportedException)
        {
            // It cannot be stopped (access denied, or it is exiting); the caller's failure, such as the timeout, is
            // what the test reports.
        }
    }

    [Theory]
    [InlineData("openbao", "KEYSGATEWAY_BAO")]
    [InlineData("vault", "KEYSGATEWAY_VAULT")]
    public async Task Responses_match_a_reference_server(string reference, string serverVariable)
    {
        string? python = Environment.GetEnvironmentVariable("KEYSGATEWAY_VAULT_PYTHON");
        string? server = Environment.GetEnvironmentVariable(serverVariable);
        if (string.IsNullOrEmpty(python) || !File.Exists(python) || string.IsNullOrEmpty(server) || !File.Exists(server))
        {
            Assert.Skip($"Not executed: KEYSGATEWAY_VAULT_PYTHON / {serverVariable} are not set.");
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        await using GatewayVaultHost host = await GatewayVaultHost.StartAsync(ct);
        await using ReferenceDevServer refServer = await ReferenceDevServer.StartAsync(server, ct);

        ProcessStartInfo start = new(python) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (string[])["-I", Interop("vault-clients", "response_diff.py"), "--gateway", host.Address, "--gateway-cacert", host.CaPath, "--reference", refServer.Address, "--reference-name", reference])
        {
            start.ArgumentList.Add(a);
        }

        start.Environment["KG_GATEWAY_TOKEN"] = host.AdminToken;
        start.Environment["KG_REFERENCE_TOKEN"] = refServer.RootToken;
        using Process process = Process.Start(start)!;
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(ct);
        Task<string> stderr = process.StandardError.ReadToEndAsync(ct);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            KillProcessTree(process);
        }

        string output = await stdout;
        TestContext.Current.SendDiagnosticMessage(output);
        if (Environment.GetEnvironmentVariable("KEYSGATEWAY_INTEROP_REPORT_DIR") is { Length: > 0 } reportDir)
        {
            Directory.CreateDirectory(reportDir);
            await File.WriteAllTextAsync(Path.Combine(reportDir, $"vault-response-diff-{reference}.json"), output, ct);
        }

        Assert.True(process.ExitCode == 0, output + Environment.NewLine + await stderr);
        Assert.Contains("\"unexpected\": 0", output, StringComparison.Ordinal);
    }

    /// <summary>A local OpenBao or HashiCorp Vault dev server (in-memory, unsealed, loopback): the response diff's reference.</summary>
    private sealed class ReferenceDevServer : IAsyncDisposable
    {
        private Process process = null!;

        public string Address { get; private set; } = string.Empty;

        public string RootToken { get; } = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

        public static async Task<ReferenceDevServer> StartAsync(string executable, CancellationToken ct)
        {
            ReferenceDevServer server = new();
            try
            {
                return await server.StartProcessAsync(executable, ct);
            }
            catch
            {
                // Cancelled or never became healthy: do not leave the dev server running.
                server.Kill();
                throw;
            }
        }

        public ValueTask DisposeAsync()
        {
            Kill();
            return ValueTask.CompletedTask;
        }

        private async Task<ReferenceDevServer> StartProcessAsync(string executable, CancellationToken ct)
        {
            ReferenceDevServer server = this;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                // The dev server also listens on port + 1 (cluster), so both must be free.
                int port = FreePortPair();
                ProcessStartInfo start = new(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (string a in (string[])["server", "-dev", $"-dev-listen-address=127.0.0.1:{port}", $"-dev-root-token-id={server.RootToken}", "-log-level=error"])
                {
                    start.ArgumentList.Add(a);
                }

                server.process = Process.Start(start)!;
                server.process.OutputDataReceived += (_, _) => { };
                server.process.ErrorDataReceived += (_, _) => { };
                server.process.BeginOutputReadLine();
                server.process.BeginErrorReadLine();
                server.Address = $"http://127.0.0.1:{port}";
                using HttpClient http = new();
                for (int i = 0; i < 50 && !server.process.HasExited; i++)
                {
                    try
                    {
                        using HttpResponseMessage r = await http.GetAsync(new Uri(server.Address + "/v1/sys/health"), ct);
                        if (r.StatusCode == HttpStatusCode.OK)
                        {
                            return server;
                        }
                    }
                    catch (HttpRequestException)
                    {
                        // Not listening yet; poll again.
                    }

                    await Task.Delay(200, ct);
                }

                server.Kill();
            }

            throw new InvalidOperationException("The reference dev server did not start.");
        }

        private static int FreePortPair()
        {
            for (int i = 0; i < 20; i++)
            {
                using System.Net.Sockets.TcpListener l = new(IPAddress.Loopback, 0);
                l.Start();
                int port = ((IPEndPoint)l.LocalEndpoint).Port;
                l.Stop();
                try
                {
                    using System.Net.Sockets.TcpListener next = new(IPAddress.Loopback, port + 1);
                    next.Start();
                    next.Stop();
                    return port;
                }
                catch (System.Net.Sockets.SocketException)
                {
                    // port + 1 is taken; try another pair.
                }
            }

            throw new InvalidOperationException("no free port pair");
        }

        private void Kill()
        {
            if (process is { HasExited: false })
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5000);
            }

            process?.Dispose();
        }
    }

    /// <summary>The Vault API over HTTPS on loopback, with a fresh test PKI and in-memory storage.</summary>
    private sealed class GatewayVaultHost : IAsyncDisposable
    {
        private static readonly byte[] Pepper = [.. Enumerable.Range(0, 32).Select(i => (byte)(i * 3))];

        private readonly TestPki pki = TestPki.Create("Vault interop");
        private readonly DevelopmentKeyProtector protector = new();
        private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-vault-interop-" + Guid.NewGuid().ToString("N"));
        private X509Certificate2 serverCert = null!;
        private WebApplication app = null!;

        public string Address { get; private set; } = string.Empty;

        public string CaPath => Path.Combine(dir, "ca.pem");

        public string AdminToken { get; } = VaultTokens.Create();

        public string ScopedToken { get; } = VaultTokens.Create();

        public static async Task<GatewayVaultHost> StartAsync(CancellationToken ct)
        {
            GatewayVaultHost host = new();
            await host.InitAsync(ct);
            return host;
        }

        public async ValueTask DisposeAsync()
        {
            await app.StopAsync(CancellationToken.None);
            await app.DisposeAsync();
            serverCert.Dispose();
            protector.Dispose();
            pki.Dispose();
            Directory.Delete(dir, recursive: true);
        }

        private async Task InitAsync(CancellationToken ct)
        {
            serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
            pki.ExportPem(dir, new Dictionary<string, X509Certificate2>());

            NamespaceId ns = NamespaceId.Parse("vault-interop");
            NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), new InMemoryMaterialStore(), protector, new NamespaceOptions { AllowDestroy = true })]);
            VaultApiOptions options = new() { TokenPepper = Pepper };
            options.Mounts.Add(new KvMount("secret", ns, KvWritePolicy.Versioned));
            options.Mounts.Add(new KvMount("tde", ns, KvWritePolicy.WriteOnce));
            options.TransitMounts.Add(new TransitMount("transit", ns));
            VaultTokenEntry admin = new()
            {
                Name = "interop-admin",
                TokenHash = VaultTokens.Hash(Pepper, AdminToken),
                Namespace = ns,
                Permissions = GatewayPermissions.DatabaseClient | GatewayPermissions.TransitClient | GatewayPermissions.Lifecycle | GatewayPermissions.ModifyAttributes | GatewayPermissions.Destroy,
            };
            foreach (string mount in (string[])["secret", "tde", "transit"])
            {
                admin.Mounts.Add(mount); // a Transit mount is reached only when the token names it
            }

            options.Tokens.Add(admin);
            VaultTokenEntry scoped = new() { Name = "interop-scoped", TokenHash = VaultTokens.Hash(Pepper, ScopedToken), Namespace = ns };
            scoped.Mounts.Add("tde");
            options.Tokens.Add(scoped);

            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(serverCert)));
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(_ => new KvService(registry, TimeProvider.System, NullLogger<KvService>.Instance));
            builder.Services.AddSingleton(_ => new TransitService(registry, TimeProvider.System, NullLogger<TransitService>.Instance));
            builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), options, NullLogger<TransitRequestHandler>.Instance));
            builder.Services.AddSingleton(new VaultTokenAuthenticator(options));
            builder.Services.AddSingleton<VaultRequestHandler>();
            app = builder.Build();
            app.MapVaultApi();
            await app.StartAsync(ct);
            Address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        }
    }
}
