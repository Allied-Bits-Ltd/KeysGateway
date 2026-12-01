using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Kmip.Tests.Server;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Kmip.Tests.Interop;

/// <summary>
/// Drives the real KMIP TLS listener with the PyKMIP client (a test tool, never a dependency).
/// </summary>
/// <remarks>
/// Opt-in: set <c>KEYSGATEWAY_PYKMIP_PYTHON</c> to a Python interpreter with PyKMIP's dependencies
/// (see interop/pykmip/README.md) and <c>KEYSGATEWAY_PYKMIP_SRC</c> to the PyKMIP source tree. Without them the
/// test is reported as skipped (not executed), never as passed.
/// </remarks>
public sealed class PyKmipInteropTests
{
    [Theory]
    [InlineData("1.4")]
    [InlineData("2.0")]
    public async Task PyKmip_client_round_trips_against_the_listener(string version)
    {
        string? python = Environment.GetEnvironmentVariable("KEYSGATEWAY_PYKMIP_PYTHON");
        string? source = Environment.GetEnvironmentVariable("KEYSGATEWAY_PYKMIP_SRC");
        if (string.IsNullOrEmpty(python) || string.IsNullOrEmpty(source) || !File.Exists(python))
        {
            Assert.Skip("Not executed: KEYSGATEWAY_PYKMIP_PYTHON / KEYSGATEWAY_PYKMIP_SRC are not set.");
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        using TestPki pki = TestPki.Create();
        using X509Certificate2 serverCert = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        using X509Certificate2 clientCert = pki.IssueClient("pykmip");
        string pkiDir = Path.Combine(Path.GetTempPath(), "kg-pykmip-" + Guid.NewGuid().ToString("N"));
        pki.ExportPem(pkiDir, new Dictionary<string, X509Certificate2> { ["client"] = clientCert });

        const GatewayPermissions all = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;
        using KmipTestHost host = new(all, new NamespaceOptions { AllowDestroy = true });
        KmipServerOptions options = new() { Address = IPAddress.Loopback, Port = 0, ServerCertificate = serverCert };
        options.TrustedClientRoots.Add(pki.TrustAnchor);
        options.ClientRules.Add(new KmipClientRule { Name = "pykmip", Namespace = NamespaceId.Parse("pg-a"), SubjectCommonName = "pykmip", Permissions = all });
        using KmipTlsListener listener = new(options, host.Engine, NullLogger<KmipTlsListener>.Instance);
        await listener.StartAsync(ct);
        try
        {
            int port = (await listener.Started.WaitAsync(TimeSpan.FromSeconds(10), ct)).Port;
            string script = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "interop", "pykmip", "pykmip_interop.py"));
            ProcessStartInfo start = new(python)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            start.ArgumentList.Add(script);
            start.ArgumentList.Add("--host");
            start.ArgumentList.Add("127.0.0.1");
            start.ArgumentList.Add("--port");
            start.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            start.ArgumentList.Add("--pki");
            start.ArgumentList.Add(pkiDir);
            start.ArgumentList.Add("--version");
            start.ArgumentList.Add(version);
            start.Environment["PYTHONPATH"] = source;
            start.Environment["PYTHONWARNINGS"] = "ignore";

            using Process process = Process.Start(start)!;
            Task<string> stdout = process.StandardOutput.ReadToEndAsync(ct);
            Task<string> stderr = process.StandardError.ReadToEndAsync(ct);
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            await process.WaitForExitAsync(timeout.Token);
            string output = await stdout;
            TestContext.Current.SendDiagnosticMessage(output);
            if (Environment.GetEnvironmentVariable("KEYSGATEWAY_INTEROP_REPORT_DIR") is { Length: > 0 } reportDir)
            {
                Directory.CreateDirectory(reportDir);
                await File.WriteAllTextAsync(Path.Combine(reportDir, $"pykmip-{version}.json"), output, ct);
            }

            Assert.True(process.ExitCode == 0, output + Environment.NewLine + await stderr);
            Assert.Contains("\"passed\": true", output, StringComparison.Ordinal);
            Assert.Equal(19, output.Split("\"passed\": true").Length - 2); // 19 steps plus the overall flag
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
            Directory.Delete(pkiDir, recursive: true);
        }
    }
}
