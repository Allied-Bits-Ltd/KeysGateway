using KeysGateway.Server.Configuration;
using KeysGateway.Server.Logging;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Admin;

/// <summary>
/// Runs an admin command in a host with the server's log outputs: the console (standard error), and the configured
/// syslog output and Event Log source, so that what an admin command does (a rebuild writes a new root key) reaches the
/// same log as the gateway's own events. The log file (<c>Logging:File</c>) is the gateway's alone: admin commands never
/// open it.
/// </summary>
internal static class AdminHost
{
    /// <summary>Builds the admin host, runs the command and stops the host, which writes the queued log messages.</summary>
    /// <param name="hostArgs">The host options (<c>--contentRoot</c>, <c>--Section:Key value</c>).</param>
    /// <param name="adminArgs">The arguments after <c>admin</c>, without host options.</param>
    /// <param name="localizationWarning">The warning about the configured language, or <see langword="null"/>.</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="output">Standard output (reports).</param>
    /// <param name="error">Standard error (problems, and log output failures).</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The exit code.</returns>
    public static async Task<int> RunAsync(
        string[] hostArgs, IReadOnlyList<string> adminArgs, string? localizationWarning, Func<string, string?> environment, TextWriter output, TextWriter error, CancellationToken ct)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(hostArgs);
        string contentRoot = builder.Environment.ContentRootPath;
        if (!ConfigurationBinding.TryBind(builder.Configuration, contentRoot, out GatewayConfiguration? config, out string? problem))
        {
            if (localizationWarning is not null)
            {
                await error.WriteLineAsync(localizationWarning).ConfigureAwait(false);
            }

            await error.WriteLineAsync(new GatewayConfigurationException([problem!]).Message).ConfigureAwait(false);
            return ConfigCommands.Invalid;
        }

        // The server's outputs, with the same checks of their settings (Program.cs), except the log file: the gateway
        // keeps that file open while it runs, and a second writer (a command run while the gateway runs, perhaps as
        // another user) would write into it at its own offset or roll it over under the gateway.
        builder.Logging.ClearProviders();
        builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
        List<string> errors = [.. builder.Logging.AddSyslog(builder.Configuration, error)];
        if (errors.Count > 0)
        {
            await error.WriteLineAsync(new GatewayConfigurationException(errors).Message).ConfigureAwait(false);
            return ConfigCommands.Invalid;
        }

        if (OperatingSystem.IsWindows())
        {
            AddEventLog(builder.Logging);
        }

        builder.Services.ConfigureEventLogSource(builder.Configuration);

        // Disposing the host disposes the syslog provider, which writes what it still holds.
        using IHost host = builder.Build();
        ILoggerFactory loggers = host.Services.GetRequiredService<ILoggerFactory>();
        if (localizationWarning is not null)
        {
            loggers.CreateLogger("KeysGateway.Server").LogLocalizationWarning(localizationWarning);
        }

        return await AdminCommands.RunAsync(adminArgs, config!, environment, output, error, loggers, ct).ConfigureAwait(false);
    }

    // The Event Log output, as the server host has it by default. The host builder's default filter for it (Warning and
    // above unless Logging:EventLog:LogLevel says otherwise) is kept by ClearProviders.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void AddEventLog(ILoggingBuilder logging) => logging.AddEventLog();
}
