using System.Diagnostics;
using System.Text.Json;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Objects;
using KeysGateway.Health;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Health;

/// <summary>
/// Runs the readiness checks on a fixed interval and keeps the last result for <c>/health/ready</c>, so a
/// probe never triggers cloud calls of its own. Checks: every namespace's metadata store answers and its root key
/// unwraps with the KEK; every backend component (material stores, protectors) is reachable.
/// </summary>
/// <remarks>
/// The endpoint reports only check names and statuses. Problem details (which may name keys or vaults) go to the log,
/// when a check changes state.
/// </remarks>
internal sealed class ReadinessMonitor : BackgroundService
{
    private readonly NamespaceRegistry registry;
    private readonly TimeSpan interval;
    private readonly TimeProvider time;
    private readonly ILogger<ReadinessMonitor> logger;
    private readonly Dictionary<string, bool> previous = new(StringComparer.Ordinal);
    private volatile ReadinessReport report = new("Unknown", null, []);

    public ReadinessMonitor(NamespaceRegistry registry, TimeSpan interval, TimeProvider time, ILogger<ReadinessMonitor> logger)
    {
        this.registry = registry;
        this.interval = interval;
        this.time = time;
        this.logger = logger;
    }

    /// <summary>Gets the last result.</summary>
    public ReadinessReport Report => report;

    /// <summary>Runs every check once and publishes the result.</summary>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The new report.</returns>
    public async Task<ReadinessReport> CheckNowAsync(CancellationToken ct)
    {
        long started = Stopwatch.GetTimestamp();
        List<ReadinessCheck> checks = [];
        List<IBackendHealthCheck> components = [.. registry.Namespaces.SelectMany(n => new object[] { n.Material, n.Protector }).Distinct().OfType<IBackendHealthCheck>()];
        logger.LogReadinessStarted(registry.Namespaces.Count, components.Count);
        foreach (GatewayNamespace ns in registry.Namespaces.OrderBy(n => n.Id.Value, StringComparer.Ordinal))
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            long checkStarted = Stopwatch.GetTimestamp();
            (bool ready, string detail) = await WithTimeoutAsync(() => NamespaceHealth.CheckAsync(ns, logger, timeout.Token), ct).ConfigureAwait(false);
            checks.Add(Track($"namespace-{checks.Count + 1}", "namespace:" + ns.Id.Value, ready ? "Healthy" : "Unhealthy", detail, checkStarted));
        }

        int backends = 0;
        foreach (IBackendHealthCheck component in components)
        {
            long checkStarted = Stopwatch.GetTimestamp();
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            BackendHealth health;
            try
            {
                health = await component.CheckHealthAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                health = new BackendHealth(BackendHealthStatus.Degraded, component.GetType().Name, [ServerMessages.HealthCheckTimedOut.CurrentValue]);
            }
#pragma warning disable CA1031 // A backend's unexpected exception is a failed check, reported by type only.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                health = new BackendHealth(BackendHealthStatus.Degraded, component.GetType().Name, [ServerMessages.HealthCheckFailed.Filled(ex.GetType().Name)]);
            }

            // Unsafe (for example a KEK that may be deleted) is reported but still serves; Degraded means unreachable.
            string status = health.Status switch
            {
                BackendHealthStatus.Healthy => "Healthy",
                BackendHealthStatus.Unsafe => "Unsafe",
                _ => "Unhealthy",
            };
            checks.Add(Track($"backend-{++backends}", "backend:" + health.Component, status, string.Join("; ", health.Problems), checkStarted));
        }

        ReadinessReport next = new(checks.TrueForAll(c => c.Status != "Unhealthy") ? "Healthy" : "Unhealthy", time.GetUtcNow(), checks);
        report = next;
        logger.LogReadinessCompleted(Stopwatch.GetElapsedTime(started).TotalMilliseconds, next.Status, checks.Count, checks.Count(c => c.Status == "Unhealthy"));
        return next;
    }

    /// <summary>Writes the last report as JSON: 200 when ready, 503 otherwise (also before the first check completes).</summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A task.</returns>
    public Task WriteReadyAsync(HttpContext context)
    {
        ReadinessReport current = report;
        context.Response.StatusCode = current.Status == "Healthy" ? 200 : 503;
        context.Response.Headers.CacheControl = "no-store";
        return context.Response.WriteAsJsonAsync(current, JsonOptions, context.RequestAborted);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(interval, time);
        do
        {
            try
            {
                await CheckNowAsync(stoppingToken).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // The readiness loop must never fault the host; the next run reports again.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                logger.LogReadinessRunFailed(ex.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static async Task<(bool Ready, string Detail)> WithTimeoutAsync(Func<Task<(bool Ready, string Detail)>> check, CancellationToken ct)
    {
        try
        {
            return await check().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (false, ServerMessages.CheckTimedOut.CurrentValue);
        }
    }

    // The published check carries an opaque name and Healthy/Unhealthy only (backend names,
    // key identifiers, paths and "Unsafe" are configuration details); the log keeps the real name and the details.
    private ReadinessCheck Track(string publicName, string realName, string status, string detail, long started)
    {
        logger.LogReadinessCheckResult(publicName, realName, status, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        if (detail.Length > 0)
        {
            logger.LogReadinessDetail(publicName, realName, detail);
        }

        bool healthy = status != "Unhealthy";
        if (!previous.TryGetValue(realName, out bool was) || was != healthy)
        {
            if (healthy)
            {
                logger.LogReadinessHealthy(Check: publicName, Component: realName, Status: status, Detail: detail);
            }
            else
            {
                logger.LogReadinessUnhealthy(Check: publicName, Component: realName, Detail: detail);
            }

            previous[realName] = healthy;
        }

        return new ReadinessCheck(publicName, healthy ? "Healthy" : "Unhealthy");
    }
}
