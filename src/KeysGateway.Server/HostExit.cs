using System.Net.Sockets;
using System.ServiceProcess;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>The process exit code once the host has stopped.</summary>
internal static class HostExit
{
    /// <summary>
    /// The exit code after a background service failed (70, <c>EX_SOFTWARE</c>). It must differ from 1 (invalid
    /// configuration) and 243 (a credential that cannot be loaded), which the packaged systemd unit lists in
    /// <c>RestartPreventExitStatus</c>: a failed background service is worth a restart, a configuration error is not.
    /// </summary>
    public const int BackgroundServiceFailed = 70;

    /// <summary>
    /// The exit code when the gateway could not start for a reason that a later start may not meet (75,
    /// <c>EX_TEMPFAIL</c>): a busy or locked database, an I/O error, a port in use, an unexpected exception. Like
    /// <see cref="BackgroundServiceFailed"/> it is not in the systemd unit's <c>RestartPreventExitStatus</c>, so the
    /// gateway is restarted; an invalid configuration (1) is not.
    /// </summary>
    public const int StartupFailed = 75;

    /// <summary>The exit code of an invalid configuration (1): a restart cannot fix it.</summary>
    public const int InvalidConfiguration = 1;

    /// <summary>
    /// Gets the host's background services. Call it before the host runs: running a host disposes its services.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns>The background services.</returns>
    public static IReadOnlyList<BackgroundService> BackgroundServices(IServiceProvider services)
        => [.. services.GetServices<IHostedService>().OfType<BackgroundService>()];

    /// <summary>
    /// Returns <see cref="BackgroundServiceFailed"/> when a background service failed (it stopped the host) and 0
    /// otherwise. A default .NET host stops with exit code 0 after such a failure, which neither systemd's
    /// <c>Restart=on-failure</c> nor the Windows recovery actions treat as a failure. Call it after the host stopped: a
    /// service cancelled by the shutdown itself is not a failure here; one cancelled before the shutdown is reported by
    /// <see cref="ReportWhileStopping"/>.
    /// </summary>
    /// <param name="services">The background services, from <see cref="BackgroundServices"/>.</param>
    /// <returns>The exit code.</returns>
    public static int Code(IReadOnlyList<BackgroundService> services)
        => services.Any(s => s.ExecuteTask is { IsFaulted: true }) ? BackgroundServiceFailed : 0;

    /// <summary>
    /// Sets the exit code while the host stops, before the host lifetime reports the end: a Windows service reports
    /// <c>SERVICE_STOPPED</c> with its exit code before <c>Main</c> returns, so the value <c>Main</c> returns would come
    /// too late for the service manager's recovery actions.
    /// </summary>
    /// <remarks>
    /// <para>A background service that ended by cancellation before the host began to stop failed as well: a stray
    /// <see cref="OperationCanceledException"/> (a timeout or a token of its own) ended it, not the shutdown. The host
    /// treats such a task like a faulted one (it logs it and, with the default
    /// <see cref="BackgroundServiceExceptionBehavior.StopHost"/>, stops), but its task is <c>Canceled</c>, not
    /// <c>Faulted</c>. The check runs when the host begins to stop, before it cancels its services: a task already
    /// cancelled then was not cancelled by the shutdown.</para>
    /// <para>This does not hold while the host is still starting: a background service links its stopping token to the
    /// start token, which the stop cancels, so a stop during start-up cancels the services that had already started
    /// before this check runs. Cancelled tasks are therefore not counted then; a faulted one still is.</para>
    /// </remarks>
    /// <param name="host">The host, before it runs.</param>
    /// <param name="services">The background services, from <see cref="BackgroundServices"/>.</param>
    /// <returns>A function that gives the exit code once the host has stopped.</returns>
    public static Func<int> ReportWhileStopping(IHost host, IReadOnlyList<BackgroundService> services)
    {
        IHostApplicationLifetime lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        ILogger logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(HostExit).FullName!);
        int whileStopping = 0;
        lifetime.ApplicationStopping.Register(() =>
        {
            // Before the host has started, the stop itself cancelled the services that had started (see the remarks).
            bool started = lifetime.ApplicationStarted.IsCancellationRequested;
            if (started)
            {
                foreach (BackgroundService cancelled in services.Where(s => s.ExecuteTask is { IsCanceled: true }))
                {
                    logger.LogBackgroundServiceCancelled(cancelled.GetType().Name, BackgroundServiceFailed);
                }
            }

            whileStopping = services.Any(s => s.ExecuteTask is { IsFaulted: true } || (started && s.ExecuteTask is { IsCanceled: true })) ? BackgroundServiceFailed : 0;
            if (whileStopping != 0)
            {
                Set(host, whileStopping);
            }
        });

        return () => whileStopping != 0 ? whileStopping : Code(services);
    }

    /// <summary>
    /// Classifies an exception that stopped the host from starting (a listener that could not bind, a hosted service
    /// that failed to start) and gives the exit code and what to log.
    /// </summary>
    /// <param name="exception">The exception from starting the host.</param>
    /// <returns>The exit code and the log fields.</returns>
    public static StartFailure ClassifyStartFailure(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        SocketException? socket = null;
        IOException? io = null;
        for (Exception? e = exception; e is not null; e = e.InnerException)
        {
            socket ??= e as SocketException;
            io ??= e as IOException;
        }

        // The message of an I/O or socket exception names the address and port (Kestrel: "Failed to bind to address
        // http://127.0.0.1:8200: address already in use."); it never holds a secret. Any other exception is logged by
        // type only: its message could quote a backend response.
        string detail = io?.Message ?? socket?.Message ?? ServerMessages.HostStartNoDetail.CurrentValue;
        string type = exception.GetType().Name;
        return socket?.SocketErrorCode switch
        {
            // Another process holds the port: often the previous instance that is still stopping, or a process that
            // ends. A later start may succeed, so the service managers restart the gateway.
            SocketError.AddressAlreadyInUse => new(StartupFailed, "address-in-use", type, detail), // fixed text: reason code
            // The configured address is not on this machine yet: at boot the network may come up after the gateway.
            SocketError.AddressNotAvailable => new(StartupFailed, "address-not-available", type, detail), // fixed text: reason code
            // A port below 1024 without the right to bind it, or a port the system reserved: a restart does not change
            // that. The configuration or the service account must change, so it is reported as a configuration error,
            // which the systemd unit does not restart on.
            SocketError.AccessDenied => new(InvalidConfiguration, "access-denied", type, detail), // fixed text: reason code
            // Any other socket or I/O error, and an unexpected exception, may be gone at the next start.
            { } => new(StartupFailed, "socket-error", type, detail), // fixed text: reason code
            null when io is not null => new(StartupFailed, "io-error", type, detail), // fixed text: reason code
            null => new(StartupFailed, "unexpected", type, detail), // fixed text: reason code
        };
    }

    /// <summary>
    /// Starts the host, as <c>RunAsync</c> does, but reports a start that did not complete as an event and an exit code
    /// rather than an unhandled exception: a failed start (a listener port in use) through
    /// <see cref="StartFailedAsync"/>, and a stop during start-up (a background service that failed at once, a stop
    /// signal) with the code that <paramref name="exitCode"/> gives, 70 or 0.
    /// </summary>
    /// <param name="host">The host, before it runs.</param>
    /// <param name="exitCode">The exit code once the host has stopped, from <see cref="ReportWhileStopping"/>.</param>
    /// <param name="error">Standard error, for the one-line summary of a failed start.</param>
    /// <returns><see langword="null"/> once the host has started; otherwise the exit code.</returns>
    public static async Task<int?> StartAsync(IHost host, Func<int> exitCode, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(exitCode);
        IHostApplicationLifetime lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        try
        {
            await host.StartAsync().ConfigureAwait(false);
            return null;
        }
        catch (OperationCanceledException) when (lifetime.ApplicationStopping.IsCancellationRequested)
        {
            // The host began to stop before it had started: the start was cancelled, nothing failed to start.
            return await StoppedDuringStartAsync(host, exitCode()).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A failed start is reported by its type and, for socket and I/O errors, the address.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return await StartFailedAsync(host, ex, error).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Reports a host that began to stop while it was starting, and stops the services that did start.
    /// </summary>
    /// <param name="host">The host.</param>
    /// <param name="code">The exit code: <see cref="BackgroundServiceFailed"/> or 0.</param>
    /// <returns>The exit code.</returns>
    private static async Task<int> StoppedDuringStartAsync(IHost host, int code)
    {
        ILogger logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(HostExit).FullName!);
        logger.LogHostStoppedDuringStart(code == 0 ? "stop-requested" : "background-service-failed", code); // fixed text: reason code
        if (code != 0)
        {
            Set(host, code);
        }

        try
        {
            await host.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The start was already cancelled: a failure to stop changes neither the exit code nor the report.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            logger.LogHostStopAfterFailedStart(ex.GetType().Name);
        }

        return code;
    }

    /// <summary>
    /// Reports a host that failed to start: logs the failure, sets the exit code (also for the Windows service manager,
    /// before the host lifetime reports the end), and stops the services that did start.
    /// </summary>
    /// <param name="host">The host whose start failed.</param>
    /// <param name="exception">The exception from starting it.</param>
    /// <param name="error">Standard error, for the one-line summary.</param>
    /// <returns>The exit code.</returns>
    public static async Task<int> StartFailedAsync(IHost host, Exception exception, TextWriter error)
    {
        StartFailure failure = ClassifyStartFailure(exception);
        ILogger logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(HostExit).FullName!);
        logger.LogHostStartFailed(failure.Reason, failure.ExceptionType, failure.Detail, failure.ExitCode);
        error.WriteLine(ServerMessages.HostStartFailed.Filled(failure.Reason, failure.ExceptionType, failure.Detail, failure.ExitCode));
        Set(host, failure.ExitCode);
        try
        {
            // The background services that started before the failure, and the logging outputs, end in order.
            await host.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The start already failed: a failure to stop changes neither the exit code nor the report.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            logger.LogHostStopAfterFailedStart(ex.GetType().Name);
        }

        return failure.ExitCode;
    }

    private static void Set(IHost host, int code)
    {
        Environment.ExitCode = code;
        if (OperatingSystem.IsWindows() && host.Services.GetRequiredService<IHostLifetime>() is ServiceBase service)
        {
            service.ExitCode = code;
        }
    }

    /// <summary>A failed host start, classified.</summary>
    /// <param name="ExitCode">The process exit code.</param>
    /// <param name="Reason">A short reason code: <c>address-in-use</c>, <c>address-not-available</c>, <c>access-denied</c>,
    /// <c>socket-error</c>, <c>io-error</c> or <c>unexpected</c>.</param>
    /// <param name="ExceptionType">The exception's type name.</param>
    /// <param name="Detail">The address and the error for a socket or I/O error; otherwise a note that no detail is logged.</param>
    internal sealed record StartFailure(int ExitCode, string Reason, string ExceptionType, string Detail);
}
