using System.Net;
using System.Security.Cryptography;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Transit;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;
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
    GatewayConfiguration validateConfig = new();
    try
    {
        validateHost.Configuration.GetSection(GatewayConfiguration.SectionName).Bind(validateConfig);
    }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine(ServerMessages.ConfigProblem.Filled(GatewayConfiguration.SectionName, ex.Message));
        return ConfigCommands.Invalid;
    }

    ConfigurationPaths.Resolve(validateConfig, validateHost.Environment.ContentRootPath);
    return ConfigCommands.Validate(validateConfig, Environment.GetEnvironmentVariable, Console.Out, Console.Error, validateHost.Configuration, validateHost.Environment.ContentRootPath);
}

if (args.Length >= 1 && args[0] == "admin")
{
    (List<string> hostArgs, List<string> adminArgs) = SplitHostOptions(args, 1);

    HostApplicationBuilder adminHost = Host.CreateApplicationBuilder(hostArgs.ToArray());
    adminHost.Logging.ClearProviders();
    adminHost.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
    using IHost host = adminHost.Build();
    if (localizationWarning is not null)
    {
        host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("KeysGateway.Server").LogLocalizationWarning(localizationWarning);
    }

    GatewayConfiguration adminConfig = new();
    adminHost.Configuration.GetSection(GatewayConfiguration.SectionName).Bind(adminConfig);
    ConfigurationPaths.Resolve(adminConfig, adminHost.Environment.ContentRootPath);
    using CancellationTokenSource cancel = new();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cancel.Cancel();
    };
    return await KeysGateway.Server.Admin.AdminCommands.RunAsync(
        adminArgs, adminConfig, Environment.GetEnvironmentVariable, Console.Out, Console.Error, host.Services.GetRequiredService<ILoggerFactory>(), cancel.Token).ConfigureAwait(false);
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
GatewayConfiguration config = new();
builder.Configuration.GetSection(GatewayConfiguration.SectionName).Bind(config);
ConfigurationPaths.Resolve(config, builder.Environment.ContentRootPath);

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
GatewayRuntime runtime;
try
{
    runtime = await GatewayComposer.BuildAsync(config, Environment.GetEnvironmentVariable, CancellationToken.None, loggers: startupLoggers).ConfigureAwait(false);
}
catch (GatewayConfigurationException ex)
{
    // Write the held start-up events (they show how far the start-up came) through the configured providers.
    using (WebApplication failed = builder.Build())
    {
        startupLoggers.Attach(failed.Services.GetRequiredService<ILoggerFactory>());
    }

    Console.Error.WriteLine(ex.Message);
    return 1;
}

// Under systemd (Type=notify) or the Windows service manager these integrate start-up, shutdown and logging;
// elsewhere they do nothing.
builder.Host.UseSystemd();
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
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    if (runtime.Vault is not null)
    {
        Uri url = new(config.Vault.Url);
        IPAddress address = EndpointAddress.Parse(url.Host)!; // validated by the composer
        kestrel.Listen(address, url.Port, listen =>
        {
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
        kestrel.Listen(address, health.Port, listen => listen.Protocols = HttpProtocols.Http1);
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

builder.Services.AddHostedService(sp => new ConfigurationReloader(
    builder.Configuration,
    config,
    builder.Environment.ContentRootPath,
    Environment.GetEnvironmentVariable,
    [.. runtime.Registry.Namespaces.Select(n => n.Id)],
    sp.GetService<KmipTlsListener>(),
    sp.GetService<VaultTokenAuthenticator>(),
    vaultCertificate,
    TimeSpan.FromSeconds(30),
    sp.GetRequiredService<ILogger<ConfigurationReloader>>()));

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

await app.RunAsync().ConfigureAwait(false);
return 0;
