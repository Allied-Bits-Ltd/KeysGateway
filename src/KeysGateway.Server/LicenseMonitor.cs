using System.Globalization;

using KeysGateway.Licensing;
using KeysGateway.Server.Translations;

using Microsoft.Extensions.Primitives;

namespace KeysGateway.Server;

/// <summary>
/// Checks the licence key again after every configuration reload and whenever the key file at the configured path
/// appears, disappears or changes, and logs the result (events 7300–7305). The result is information only: it never
/// changes the start-up, the request handling or the exit code.
/// </summary>
/// <remarks>
/// The start-up check runs before the host exists (<see cref="CheckOnce"/>); this service watches from then on. A changed
/// <c>License:KeyFile</c> setting is followed: after a reload the file at the new path is the one checked and watched.
/// </remarks>
internal sealed class LicenseMonitor : BackgroundService
{
    private readonly IConfiguration configuration;
    private readonly string contentRoot;
    private readonly Func<LicenseChecker> checker;
    private readonly TimeProvider time;
    private readonly TimeSpan pollInterval;
    private readonly ILogger<LicenseMonitor> logger;
    private readonly SemaphoreSlim changed = new(0, 1);
    private readonly Lock gate = new();
    private string fileStamp;
    private bool failureReported;

    public LicenseMonitor(IConfiguration configuration, string contentRoot, LicenseChecker checker, TimeProvider time, TimeSpan pollInterval, ILogger<LicenseMonitor> logger)
        : this(configuration, contentRoot, () => checker, time, pollInterval, logger)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="LicenseMonitor"/> class whose checker is created at the first check, so that a checker that cannot be created fails a check, not the host.</summary>
    /// <param name="configuration">The configuration that holds <c>KeysGateway:License:KeyFile</c>.</param>
    /// <param name="contentRoot">The content root that a relative path is resolved against.</param>
    /// <param name="checker">Returns the checker.</param>
    /// <param name="time">The clock.</param>
    /// <param name="pollInterval">How often the key file is looked at.</param>
    /// <param name="logger">The logger.</param>
    public LicenseMonitor(IConfiguration configuration, string contentRoot, Func<LicenseChecker> checker, TimeProvider time, TimeSpan pollInterval, ILogger<LicenseMonitor> logger)
    {
        this.configuration = configuration;
        this.contentRoot = contentRoot;
        this.checker = checker;
        this.time = time;
        this.pollInterval = pollInterval;
        this.logger = logger;
        fileStamp = FileStamp();
    }

    /// <summary>Gets how long a change must be quiet before the check runs (editors write a file several times).</summary>
    internal TimeSpan Debounce { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Checks the licence key once, without a monitor: the start-up check.</summary>
    /// <param name="configuration">The configuration that holds <c>KeysGateway:License:KeyFile</c>.</param>
    /// <param name="contentRoot">The content root that a relative path is resolved against.</param>
    /// <param name="checker">The checker.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="trigger">Why the check runs, for the log.</param>
    /// <returns>The result.</returns>
    public static LicenseCheckResult CheckOnce(IConfiguration configuration, string contentRoot, LicenseChecker checker, ILogger logger, string trigger) =>
        Check(configuration, contentRoot, checker, TimeProvider.System, logger, trigger);

    /// <summary>
    /// The start-up check: like <see cref="CheckOnce"/>, but an exception, including one from creating the checker, is
    /// logged by its type (event 6072) and the start-up goes on.
    /// </summary>
    /// <param name="configuration">The configuration that holds <c>KeysGateway:License:KeyFile</c>.</param>
    /// <param name="contentRoot">The content root that a relative path is resolved against.</param>
    /// <param name="checker">Returns the checker.</param>
    /// <param name="logger">The logger.</param>
    /// <returns>The result, or <see langword="null"/> when the check failed.</returns>
    public static LicenseCheckResult? CheckAtStartup(IConfiguration configuration, string contentRoot, Func<LicenseChecker> checker, ILogger logger)
    {
        try
        {
            return CheckOnce(configuration, contentRoot, checker(), logger, LicenseLog.StartupTrigger);
        }
#pragma warning disable CA1031 // The licence check must never stop the start-up.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            // The type only: the message could quote a path or a configuration value.
            logger.LogLicenseStartupCheckFailed(ex.GetType().Name);
            return null;
        }
    }

    /// <summary>Checks the licence key now and logs the result.</summary>
    /// <param name="trigger">Why the check runs, for the log.</param>
    /// <returns>The result.</returns>
    public LicenseCheckResult CheckNow(string trigger)
    {
        lock (gate)
        {
            // The stamp is taken before the file is read, so a change during the check is seen by the next poll.
            fileStamp = FileStamp();
            return Check(configuration, contentRoot, checker(), time, logger, trigger);
        }
    }

    public override void Dispose()
    {
        changed.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using IDisposable subscription = ChangeToken.OnChange(configuration.GetReloadToken, Signal);
        logger.LogLicenseMonitorWatching(pollInterval.ToString("c", CultureInfo.InvariantCulture));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                string trigger;
                if (await WaitForSignalAsync(stoppingToken).ConfigureAwait(false))
                {
                    trigger = LicenseLog.ConfigurationReloadTrigger;
                }
                else if (FileChanged())
                {
                    trigger = LicenseLog.KeyFileChangedTrigger;
                }
                else
                {
                    continue;
                }

                await Task.Delay(Debounce, time, stoppingToken).ConfigureAwait(false);
                if (changed.CurrentCount > 0)
                {
                    // The configuration was reloaded during the wait: one check covers both.
                    await changed.WaitAsync(stoppingToken).ConfigureAwait(false);
                    trigger = LicenseLog.ConfigurationReloadTrigger;
                }

                CheckNow(trigger);
                failureReported = false;
            }
#pragma warning disable CA1031 // Last resort: the licence check must never fault the hosted service, which would stop the gateway.
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
#pragma warning restore CA1031
            {
                // The type only: the message could quote a path or a configuration value. Once per outage: a check that
                // fails at every poll or reload is reported again only after a check has succeeded.
                if (!failureReported)
                {
                    failureReported = true;
                    logger.LogLicenseMonitorCheckFailed(ex.GetType().Name);
                }
            }
        }
    }

    /// <summary>Reads the key file at the configured path and checks it, without logging: the check that start-up, the monitor and <c>license check</c> share.</summary>
    /// <param name="configuration">The configuration that holds <c>KeysGateway:License:KeyFile</c>.</param>
    /// <param name="contentRoot">The content root that a relative path is resolved against.</param>
    /// <param name="checker">The checker.</param>
    /// <param name="clock">The clock.</param>
    /// <returns>The result.</returns>
    internal static LicenseCheckResult Evaluate(IConfiguration configuration, string contentRoot, LicenseChecker checker, TimeProvider clock) =>
        checker.Check(LicenseKeyFile.ReadConfigured(contentRoot, configuration[LicenseKeyFile.KeyFileSetting]), null, clock);

    private static LicenseCheckResult Check(IConfiguration configuration, string contentRoot, LicenseChecker checker, TimeProvider clock, ILogger logger, string trigger)
    {
        LicenseCheckResult result = Evaluate(configuration, contentRoot, checker, clock);
        LicenseLog.Write(logger, result, trigger);
        return result;
    }

    // Waits for a configuration reload or the end of the poll interval; true for a reload.
    private async Task<bool> WaitForSignalAsync(CancellationToken stoppingToken)
    {
        using CancellationTokenSource poll = new(pollInterval, time);
        using CancellationTokenSource either = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, poll.Token);
        try
        {
            await changed.WaitAsync(either.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            return false;
        }
    }

    private bool FileChanged()
    {
        string stamp = FileStamp();
        lock (gate)
        {
            return stamp != fileStamp;
        }
    }

    // The resolved path of the key file, whether it exists, its length and its last write time. Never throws: a stamp that
    // cannot be taken names the exception type, and the check that follows reports the failure.
    private string FileStamp()
    {
        try
        {
            return ReadFileStamp();
        }
#pragma warning disable CA1031 // Reading the configuration or the file system must not fail the constructor or a poll.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return "error:" + ex.GetType().Name;
        }
    }

    private string ReadFileStamp()
    {
        if (!LicenseKeyFile.TryResolvePath(contentRoot, configuration[LicenseKeyFile.KeyFileSetting], out string? path, out string? errorType))
        {
            return "invalid:" + errorType;
        }

        FileInfo file = new(path);
        return file.Exists
            ? string.Create(CultureInfo.InvariantCulture, $"{path}|{file.Length}|{file.LastWriteTimeUtc.Ticks}")
            : path + "|missing";
    }

    private void Signal()
    {
        try
        {
            changed.Release();
        }
        catch (SemaphoreFullException)
        {
            // A check is already pending.
        }
        catch (ObjectDisposedException)
        {
            // Shutting down.
        }
    }
}
