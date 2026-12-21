using System.Net;
using System.Security.Cryptography;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Transit;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Licensing;
using KeysGateway.Server;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Health;
using KeysGateway.Server.Logging;
using KeysGateway.Server.Reload;
using KeysGateway.Server.Translations;
using KeysGateway.Vault;

using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;

// Command line:
//   KeysGateway.Server                 run the gateway
//   KeysGateway.Server token create    create a Vault token; prints the token (show once) and its configuration hash
//   KeysGateway.Server pepper create   create a random token pepper (base64) for KEYSGATEWAY_TOKEN_PEPPER
//   KeysGateway.Server cert create --out-dir <dir> ...   make a certificate authority, a server and a client certificate for trials
//   KeysGateway.Server kmip-credential create <username>   create a password for a KMIP client rule credential
//   KeysGateway.Server admin <backup|check|rebuild-metadata> ...   offline administration (admin help)
//   KeysGateway.Server config validate   check the configuration offline, as the server does at start-up
//   KeysGateway.Server config init --out <file> ...   write a starter configuration (config help)
//   KeysGateway.Server license check   check the license key file and show what it grants (license help)
// The language of the messages is set first, so that every message, including configuration errors, uses it.
LocalizationConfiguration language = GatewayLocalization.ReadSettings(args);
string? localizationWarning = GatewayLocalization.Warning(GatewayLocalization.Apply(language.Culture, language.LocalizeProtocolMessages), language.Culture);

// Host options (--contentRoot, --environment, --Section:Key overrides) configure the host; the rest is the command.
static (List<string> HostArgs, List<string> CommandArgs) SplitHostOptions(string[] all, int first)
{
    List<string> hostArgs = [];
    List<string> commandArgs = [];
    int next = first;
    while (next < all.Length)
    {
        string arg = all[next++];
        bool hostOption = arg.StartsWith("--", StringComparison.Ordinal)
            && (arg.Contains(':', StringComparison.Ordinal) || arg is "--contentRoot" or "--environment" or "--applicationName");
        (hostOption ? hostArgs : commandArgs).Add(arg);
        if (hostOption && next < all.Length)
        {
            hostArgs.Add(all[next++]);
        }
    }

    return (hostArgs, commandArgs);
}

if (args.Length >= 1 && args[0] == "config")
{
    if (localizationWarning is not null)
    {
        Console.Error.WriteLine(localizationWarning);
    }

    if (args.Length >= 2 && args[1] == "init")
    {
        return ConfigCommands.Init(args[2..], Console.Out, Console.Error);
    }

    (List<string> configHostArgs, List<string> configArgs) = SplitHostOptions(args, 2);
    if (args.Length < 2 || args[1] != "validate")
    {
        return ConfigCommands.Other(args[1..], Console.Out, Console.Error);
    }

    if (configArgs.Count > 0)
    {
        Console.Error.WriteLine(ServerMessages.ConfigValidateUnexpectedArgument.Filled(CommandLines.ConfigValidate, configArgs[0]));
        return ConfigCommands.Usage;
    }

    HostApplicationBuilder validateHost = Host.CreateApplicationBuilder(configHostArgs.ToArray());
    List<string> validateHostErrors = HostSettings.Validate(validateHost.Configuration);
    if (!ConfigurationBinding.TryBind(validateHost.Configuration, validateHost.Environment.ContentRootPath, out GatewayConfiguration? validateConfig, out string? validateProblem)
        || validateHostErrors.Count > 0)
    {
        Console.Error.WriteLine(new GatewayConfigurationException([.. validateHostErrors, .. validateProblem is null ? [] : new[] { validateProblem }]).Message);
        return ConfigCommands.Invalid;
    }

    return ConfigCommands.Validate(validateConfig!, Environment.GetEnvironmentVariable, Console.Out, Console.Error, validateHost.Configuration, validateHost.Environment.ContentRootPath);
}

if (args.Length >= 1 && args[0] == "license")
{
    if (localizationWarning is not null)
    {
        Console.Error.WriteLine(localizationWarning);
    }

    (List<string> licenseHostArgs, List<string> licenseArgs) = SplitHostOptions(args, 2);
    if (args.Length < 2 || args[1] != "check")
    {
        // Without the host options, so that a bare "license" (the Linux wrapper appends --contentRoot) prints the usage.
        return LicenseCommands.Other(SplitHostOptions(args, 1).CommandArgs, Console.Out, Console.Error);
    }

    if (licenseArgs.Count > 0)
    {
        return LicenseCommands.UnexpectedArgument(licenseArgs[0], Console.Error);
    }

    // Only the configuration is needed: the command opens no database and starts no host.
    HostApplicationBuilder licenseHost = Host.CreateApplicationBuilder(licenseHostArgs.ToArray());
    return LicenseCommands.Check(licenseHost.Configuration, licenseHost.Environment.ContentRootPath, LicenseChecker.Default, Console.Out, Console.Error, TimeProvider.System);
}

if (args.Length >= 1 && args[0] == "admin")
{
    (List<string> hostArgs, List<string> adminArgs) = SplitHostOptions(args, 1);
    using CancellationTokenSource cancel = new();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cancel.Cancel();
    };

    // The console and the configured syslog and Event Log outputs (never the gateway's log file), written out before
    // the process ends.
    return await KeysGateway.Server.Admin.AdminHost.RunAsync(
        hostArgs.ToArray(), adminArgs, localizationWarning, Environment.GetEnvironmentVariable, Console.Out, Console.Error, cancel.Token).ConfigureAwait(false);
}

if (localizationWarning is not null && args.Length >= 1 && args[0] is "token" or "pepper" or "kmip-credential" or "cert")
{
    Console.Error.WriteLine(localizationWarning);
}

if (CredentialCommands.TryRun(args, Environment.GetEnvironmentVariable, Console.Out, Console.Error) is { } credentialExit)
{
    return credentialExit;
}

if (CertificateCommands.TryRun(args, Console.Out, Console.Error) is { } certificateExit)
{
    return certificateExit;
}

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// A value that does not convert to its setting's type is a configuration error (exit code 1), not a crash.
if (!ConfigurationBinding.TryBind(builder.Configuration, builder.Environment.ContentRootPath, out GatewayConfiguration? bound, out string? bindProblem))
{
    Console.Error.WriteLine(new GatewayConfigurationException([bindProblem!]).Message);
    return 1;
}

GatewayConfiguration config = bound!;

// Kestrel's own endpoint settings and forwarded headers are refused: the gateway's listeners come from the KeysGateway
// section only. "urls" and "http_ports" (set by the container base image) are overridden by the code endpoints.
List<string> hostErrors = [.. HostSettings.Validate(builder.Configuration), .. HostSettings.ValidateLogPath(builder.Configuration, config, builder.Environment.ContentRootPath)];
if (hostErrors.Count > 0)
{
    Console.Error.WriteLine(new GatewayConfigurationException(hostErrors).Message);
    return 1;
}

builder.WebHost.UseSetting(WebHostDefaults.PreferHostingUrlsKey, "false");

// Kestrel logs up to 128 bytes of a malformed request line or header at Debug, which could hold a token. The floor holds
// for every output, also for one with a level of its own in the configuration (Logging:File:LogLevel:Default).
builder.Logging.AddLevelFloor("Microsoft.AspNetCore.Server.Kestrel.BadRequests", LogLevel.Information);

// The optional syslog output (Logging:Syslog) and log file (Logging:File), and the Event Log source
// (Logging:EventLog:SourceName). They are added before anything logs.
List<string> loggingErrors = [.. builder.Logging.AddSyslog(builder.Configuration, Console.Error)];
loggingErrors.AddRange(builder.Logging.AddFileLog(builder.Configuration, builder.Environment.ContentRootPath, Console.Error));
if (loggingErrors.Count > 0)
{
    Console.Error.WriteLine(new GatewayConfigurationException(loggingErrors).Message);
    return 1;
}

builder.Services.ConfigureEventLogSource(builder.Configuration);

// The components built here log before the host exists: their events are held and replayed once it does.
using DeferredLoggerFactory startupLoggers = new();

// The licence is reported before the gateway is composed, so its events are replayed even when the start-up fails later.
// The result never changes the start-up, the request handling or the exit code, and a check that throws (even while the
// checker is created) is logged by the exception type and the start-up goes on.
LicenseMonitor.CheckAtStartup(builder.Configuration, builder.Environment.ContentRootPath, () => LicenseChecker.Default, startupLoggers.CreateLogger<LicenseMonitor>());
GatewayRuntime runtime;
try
{
    runtime = await GatewayComposer.BuildAsync(config, Environment.GetEnvironmentVariable, CancellationToken.None, loggers: startupLoggers).ConfigureAwait(false);
}
catch (GatewayConfigurationException ex)
{
    // An invalid configuration exits with 1, which the service managers do not restart on; a busy database or an I/O
    // error, which may be gone at the next start, with 75.
    return StartupFailed(builder, startupLoggers, ex);
}
#pragma warning disable CA1031 // An unexpected exception is a failed start-up, reported by type only, never a stack trace.
catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
{
    // Its message could quote a file or a backend response: the type only.
    return StartupFailed(builder, startupLoggers, new GatewayConfigurationException([ServerMessages.StartupUnexpectedException.Filled(ex.GetType().Name)], retryable: true));
}

// Writes the held start-up events (they show how far the start-up came) and the failure through the configured
// providers, and the problems to standard error.
static int StartupFailed(WebApplicationBuilder builder, DeferredLoggerFactory startupLoggers, GatewayConfigurationException ex)
{
    int exitCode = ex.Retryable ? HostExit.StartupFailed : HostExit.InvalidConfiguration;
    using (WebApplication failed = builder.Build())
    {
        startupLoggers.Attach(failed.Services.GetRequiredService<ILoggerFactory>());
        failed.Logger.LogStartupFailed(exitCode, string.Join(" | ", ex.Errors));
    }

    Console.Error.WriteLine(ex.Message);
    return exitCode;
}

// Under systemd (Type=notify) or the Windows service manager these integrate start-up, shutdown and logging;
// elsewhere they do nothing. SystemdIntegration stands in for UseSystemd, which misses systemd under ProtectProc.
SystemdIntegration.Add(builder.Services);
builder.Host.UseWindowsService(o => o.ServiceName = "KeysGateway");

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(config);
builder.Services.AddSingleton<INamespaceRegistry>(runtime.Registry);
builder.Services.AddSingleton(runtime.Registry);
builder.Services.AddSingleton(sp => new RequestAudit(sp.GetRequiredService<ILoggerFactory>()));
if (runtime.RateLimiter is not null)
{
    builder.Services.AddSingleton(runtime.RateLimiter);
}

builder.Services.AddSingleton<ManagedObjectService>(sp => new ManagedObjectService(runtime.Registry, TimeProvider.System, sp.GetRequiredService<ILogger<ManagedObjectService>>(), runtime.PlaintextCache));
builder.Services.AddSingleton<KvService>(sp => new KvService(runtime.Registry, TimeProvider.System, sp.GetRequiredService<ILogger<KvService>>(), runtime.PlaintextCache));
builder.Services.AddSingleton<TransitService>(sp => new TransitService(runtime.Registry, TimeProvider.System, sp.GetRequiredService<ILogger<TransitService>>(), runtime.TransitKeyCache));
builder.Services.AddHostedService<ReconcilerService>();
builder.Services.AddSingleton(runtime.Backups);
builder.Services.AddHostedService<SqliteMaterialBackupService>();

if (runtime.Kmip is not null)
{
    builder.Services.AddSingleton(runtime.Kmip);
    builder.Services.AddSingleton(TtlvReaderOptions.Default);
    builder.Services.AddSingleton<KmipEngine>(sp => new KmipEngine(
        KmipHandlers.Create(sp.GetRequiredService<ManagedObjectService>()),
        sp.GetRequiredService<TtlvReaderOptions>(),
        TimeProvider.System,
        sp.GetRequiredService<ILogger<KmipEngine>>(),
        sp.GetRequiredService<RequestAudit>(),
        runtime.RateLimiter)
    {
        MaxBatchItems = runtime.Kmip.MaxBatchItems,
        MaxResponseSize = runtime.Kmip.MaxResponseSize,
    });
    builder.Services.AddSingleton<KmipTlsListener>();
    builder.Services.AddHostedService(sp => sp.GetRequiredService<KmipTlsListener>());
}

CertificateHolder? vaultCertificate = runtime.VaultCertificate is null ? null : new CertificateHolder(runtime.VaultCertificate);
bool healthEndpoint = config.Health.Enabled && (runtime.Vault is not null || !string.IsNullOrEmpty(config.Health.Url));

// The probe listener on Health:Url serves a few short requests: a small connection bound of its own is enough.
const int HealthMaxConnections = 256;
const int HealthMaxConnectionsPerAddress = 16;
builder.WebHost.ConfigureKestrel(kestrel =>
{
    // Connection bounds of the Vault and health listeners, in all and per client address, each listener with its own:
    // one host that floods the Vault port cannot lock out the other clients, nor the probes on a separate Health:Url.
    ILoggerFactory connectionLoggers = kestrel.ApplicationServices.GetRequiredService<ILoggerFactory>();
    ConnectionLimiter vaultConnections = new("vault", config.Vault.MaxConnections, config.Vault.MaxConnectionsPerAddress, connectionLoggers.CreateLogger<ConnectionLimiter>()); // fixed text: listener name in logs
    ConnectionLimiter healthConnections = new("health", HealthMaxConnections, HealthMaxConnectionsPerAddress, connectionLoggers.CreateLogger<ConnectionLimiter>()); // fixed text: listener name in logs

    // Detach Kestrel from the "Kestrel" configuration section (which it would also reload on change): only the endpoints
    // below exist, with the gateway's TLS policy.
    kestrel.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
    kestrel.AddServerHeader = false;

    // Bounds for the Vault and health listeners, as the KMIP listener has. WebSockets are never used. The connection
    // count is bounded by the ConnectionLimiter of each listener rather than by Kestrel's MaxConcurrentConnections, which
    // has no per-address bound and logs one warning for every refused connection.
    kestrel.Limits.MaxConcurrentUpgradedConnections = 0;
    kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
    kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    if (runtime.Vault is not null)
    {
        Uri url = new(config.Vault.Url);
        IPAddress address = EndpointAddress.Parse(url.Host)!; // validated by the composer
        kestrel.Listen(address, url.Port, listen =>
        {
            listen.Use(vaultConnections.Apply); // before TLS: an excess connection costs no handshake
            listen.Protocols = vaultCertificate is null ? HttpProtocols.Http1 : HttpProtocols.Http1AndHttp2; // HTTP/2 needs TLS (ALPN)
            if (vaultCertificate is not null)
            {
                listen.UseHttps(https =>
                {
                    // Read for every handshake, so a reloaded certificate applies to new connections at once.
                    https.ServerCertificateSelector = (_, _) => vaultCertificate.Current;
                    https.SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13;
                    if (!OperatingSystem.IsWindows())
                    {
                        https.OnAuthenticate = (_, ssl) =>
                        {
                            if (!OperatingSystem.IsWindows() && !OperatingSystem.IsAndroid())
                            {
                                ssl.CipherSuitesPolicy = ModernCipherSuites.Policy;
                            }
                        };
                    }
                });

                if (ModernCipherSuites.NeedsPostHandshakeCheck)
                {
                    // Windows applies the OS cipher policy during the handshake; enforce the modern cipher-suite policy afterwards.
                    listen.Use(next => async connection =>
                    {
                        ITlsHandshakeFeature? tls = connection.Features.Get<ITlsHandshakeFeature>();
                        if (tls?.NegotiatedCipherSuite is { } suite && !ModernCipherSuites.IsAllowed(suite))
                        {
                            GatewayMetrics.TlsRejected("vault", "cipher");
                            connection.Abort();
                            return;
                        }

                        await next(connection).ConfigureAwait(false);
                    });
                }
            }
        });
    }

    if (config.Health.Enabled && !string.IsNullOrEmpty(config.Health.Url))
    {
        Uri health = new(config.Health.Url);
        IPAddress address = EndpointAddress.Parse(health.Host)!; // validated by the composer
        kestrel.Listen(address, health.Port, listen =>
        {
            listen.Use(healthConnections.Apply);
            listen.Protocols = HttpProtocols.Http1;
        });
    }
});

if (runtime.Vault is null && !(config.Health.Enabled && !string.IsNullOrEmpty(config.Health.Url)))
{
    builder.Services.AddSingleton<Microsoft.AspNetCore.Hosting.Server.IServer, NoHttpServer>(); // KMIP only: no HTTP port at all
}

if (runtime.Vault is not null)
{
    builder.Services.AddSingleton(runtime.Vault);
    builder.Services.AddSingleton(sp => new VaultTokenAuthenticator(runtime.Vault) { Logger = sp.GetRequiredService<ILogger<VaultTokenAuthenticator>>() });
    builder.Services.AddSingleton(sp => new TransitRequestHandler(sp.GetRequiredService<TransitService>(), runtime.Vault, sp.GetRequiredService<ILogger<TransitRequestHandler>>()));
    builder.Services.AddSingleton<VaultRequestHandler>();
}

// The readiness checks run even when no health endpoint is served: they also stop local Azure RSA wraps with an
// unusable KEK and pick up a rotated one.
ReadinessHosting.AddReadinessChecks(builder.Services, runtime.Registry, config.Health.Interval);

// How often the files that a configuration reload does not see (certificates, CAs, peppers, the licence key) are checked.
TimeSpan filePollInterval = TimeSpan.FromSeconds(30);
builder.Services.AddHostedService(sp => new ConfigurationReloader(
    builder.Configuration,
    config,
    builder.Environment.ContentRootPath,
    Environment.GetEnvironmentVariable,
    [.. runtime.Registry.Namespaces.Select(n => n.Id)],
    sp.GetService<KmipTlsListener>(),
    sp.GetService<VaultTokenAuthenticator>(),
    vaultCertificate,
    filePollInterval,
    sp.GetRequiredService<ILogger<ConfigurationReloader>>()));
builder.Services.AddHostedService(sp => new LicenseMonitor(
    builder.Configuration,
    builder.Environment.ContentRootPath,
    () => LicenseChecker.Default,
    TimeProvider.System,
    filePollInterval,
    sp.GetRequiredService<ILogger<LicenseMonitor>>()));

WebApplication app = builder.Build();
startupLoggers.Attach(app.Services.GetRequiredService<ILoggerFactory>());
app.Services.ReportFileLogFailuresThroughLog();
if (localizationWarning is not null)
{
    app.Logger.LogLocalizationWarning(localizationWarning);
}

foreach (string warning in runtime.Warnings)
{
    app.Logger.LogStartupWarning(warning);
}

if (config.Health.Enabled && !string.IsNullOrEmpty(config.Health.Url))
{
    // The plain-HTTP probe listener serves the health endpoints only, never the Vault API.
    int healthPort = new Uri(config.Health.Url).Port;
    app.Use(async (context, next) =>
    {
        if (context.Connection.LocalPort == healthPort && !context.Request.Path.StartsWithSegments("/health", StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        await next(context).ConfigureAwait(false);
    });
}

if (config.Health.Enabled && !healthEndpoint)
{
    app.Logger.LogHealthEndpointNotServed(GatewayComposer.Setting(nameof(GatewayConfiguration.Health), nameof(HealthConfiguration.Url)));
}

if (healthEndpoint)
{
    // Statuses only: no secrets, no configuration details. Liveness answers as long as the process serves requests.
    app.MapGet("/health/live", (HttpContext context) =>
    {
        context.Response.Headers.CacheControl = "no-store";
        return Results.Json(new { status = "Healthy" });
    });
    app.MapGet("/health/ready", (HttpContext context, ReadinessMonitor monitor) => monitor.WriteReadyAsync(context));
}

if (runtime.Vault is not null)
{
    app.MapVaultApi();
}

app.Lifetime.ApplicationStopped.Register(() =>
{
    foreach (IDisposable d in runtime.Disposables)
    {
        d.Dispose();
    }
});

// A background service that failed, or that a stray cancellation ended, stops the host; report it as a failure (exit
// code 70), so that systemd (Restart=on-failure) and the Windows recovery actions restart the gateway. The code is set
// while the host stops, because a Windows service reports its exit code before Main returns.
IReadOnlyList<BackgroundService> backgroundServices = HostExit.BackgroundServices(app.Services);
Func<int> exitCode = HostExit.ReportWhileStopping(app, backgroundServices);
try
{
    // What RunAsync does, with a failed start (a listener port in use) or a stop during start-up (a background service
    // that failed at once, a stop signal) reported as an event and an exit code rather than an unhandled exception with
    // a stack trace.
    if (await HostExit.StartAsync(app, exitCode, Console.Error).ConfigureAwait(false) is int notStarted)
    {
        return notStarted;
    }

    await app.WaitForShutdownAsync().ConfigureAwait(false);
}
finally
{
    await app.DisposeAsync().ConfigureAwait(false);
}

return exitCode();
