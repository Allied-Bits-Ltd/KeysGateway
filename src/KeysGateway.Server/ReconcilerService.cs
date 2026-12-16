using System.Diagnostics;

using KeysGateway.Core.Admin;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Transit;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// Periodically abandons interrupted registrations and purges their orphaned material, and retires the material of
/// destroyed objects, destroyed KV versions and destroyed Transit key versions according to the destroy policy, in every
/// namespace. Once after the start and then once a day per namespace it also deletes the material records that failed
/// writes left behind and that no running instance tracks any more (<see cref="LeftoverSweep"/>). The sweep runs last and
/// on its own: when it fails or is skipped, the other steps still run in every cycle, and the sweep is tried again after
/// <see cref="SweepRetryInterval"/>. Safe to run on several instances; the work is idempotent.
/// </summary>
internal sealed class ReconcilerService : BackgroundService
{
    private readonly ManagedObjectService service;
    private readonly KvService kv;
    private readonly TransitService transit;
    private readonly NamespaceRegistry registry;
    private readonly GatewayConfiguration config;
    private readonly ILogger<ReconcilerService> logger;

    // When each namespace is next due for a leftover sweep (Stopwatch timestamps); absent means at once (first cycle).
    private readonly Dictionary<NamespaceId, long> nextSweep = [];

    public ReconcilerService(
        ManagedObjectService service, KvService kv, TransitService transit, NamespaceRegistry registry, GatewayConfiguration config, ILogger<ReconcilerService> logger)
    {
        this.service = service;
        this.kv = kv;
        this.transit = transit;
        this.registry = registry;
        this.config = config;
        this.logger = logger;
    }

    /// <summary>Gets how often each namespace is swept for leftover records (a day): the sweep reads every document.</summary>
    internal static TimeSpan SweepInterval { get; } = TimeSpan.FromDays(1);

    /// <summary>
    /// Gets how soon a sweep that failed, or that was skipped because the consistency check found errors, is tried again
    /// (an hour): such errors are often temporary, such as an eventually consistent listing or a destroy during the check.
    /// </summary>
    internal static TimeSpan SweepRetryInterval { get; } = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(config.ReconcileInterval);
        do
        {
            long cycleStarted = Stopwatch.GetTimestamp();
            logger.LogReconcileCycleStarted(config.Namespaces.Count);
            int failed = 0;
            foreach (string id in config.Namespaces.Keys)
            {
                if (!NamespaceId.TryParse(id, out NamespaceId ns))
                {
                    logger.LogReconcileNamespaceSkipped(id);
                    continue;
                }

                if (!await ReconcileNamespaceAsync(id, ns, stoppingToken).ConfigureAwait(false))
                {
                    failed++;
                }
            }

            logger.LogReconcileCycleCompleted(
                Stopwatch.GetElapsedTime(cycleStarted).TotalMilliseconds,
                config.Namespaces.Count,
                failed,
                config.ReconcileInterval.ToString("c", System.Globalization.CultureInfo.InvariantCulture));
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    // One namespace: abandon interrupted registrations, then retire destroyed objects, KV versions and Transit key versions.
    private async Task<bool> ReconcileNamespaceAsync(string id, NamespaceId ns, CancellationToken stoppingToken)
    {
        long started = Stopwatch.GetTimestamp();
        string step = "lookup";
        try
        {
            _ = registry.GetNamespace(ns);
            step = "abandon-registrations";
            long stepStarted = Stopwatch.GetTimestamp();
            int abandoned = await service.ReconcileAsync(ns, stoppingToken).ConfigureAwait(false);
            logger.LogReconcileStep(step, id, abandoned, Stopwatch.GetElapsedTime(stepStarted).TotalMilliseconds);
            if (abandoned > 0)
            {
                logger.LogReconcilerAbandoned(Namespace: id, Count: abandoned);
            }

            step = "retire-objects";
            stepStarted = Stopwatch.GetTimestamp();
            int retired = await service.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
            logger.LogReconcileStep(step, id, retired, Stopwatch.GetElapsedTime(stepStarted).TotalMilliseconds);
            if (retired > 0)
            {
                logger.LogReconcilerRetired(Namespace: id, Count: retired);
            }

            step = "retire-kv";
            stepStarted = Stopwatch.GetTimestamp();
            int retiredKv = await kv.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
            logger.LogReconcileStep(step, id, retiredKv, Stopwatch.GetElapsedTime(stepStarted).TotalMilliseconds);
            if (retiredKv > 0)
            {
                logger.LogReconcilerRetiredKv(Namespace: id, Count: retiredKv);
            }

            step = "retire-transit";
            stepStarted = Stopwatch.GetTimestamp();
            int retiredTransit = await transit.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
            logger.LogReconcileStep(step, id, retiredTransit, Stopwatch.GetElapsedTime(stepStarted).TotalMilliseconds);
            if (retiredTransit > 0)
            {
                logger.LogReconcilerRetiredTransit(Namespace: id, Count: retiredTransit);
            }

            logger.LogReconcileNamespaceDone(id, Stopwatch.GetElapsedTime(started).TotalMilliseconds, abandoned, retired, retiredKv, retiredTransit);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogReconcilerFailed(Namespace: id, Error: ex.GetType().Name);
            logger.LogReconcileNamespaceFailed(id, step, Stopwatch.GetElapsedTime(started).TotalMilliseconds, ex.GetType().Name);
            return false;
        }

        // Last and on its own, so that a sweep that keeps failing (a listing that fails or times out) never holds up the
        // retirement steps above.
        await SweepIfDueAsync(id, ns, stoppingToken).ConfigureAwait(false);
        return true;
    }

    // The leftover sweep of one namespace, once after the start and then daily; after a failure or a skip, sooner.
    private async Task SweepIfDueAsync(string id, NamespaceId ns, CancellationToken stoppingToken)
    {
        if (nextSweep.TryGetValue(ns, out long due) && Stopwatch.GetTimestamp() < due)
        {
            return;
        }

        long started = Stopwatch.GetTimestamp();
        TimeSpan delay;
        string outcome;
        try
        {
            LeftoverSweepResult result = await LeftoverSweep.SweepAsync(registry.GetNamespace(ns), TimeProvider.System, LeftoverSweep.DefaultMinimumAge, logger, stoppingToken).ConfigureAwait(false);
            logger.LogReconcileStep("sweep-leftovers", id, result.Deleted, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            (delay, outcome) = result.Completed ? (SweepInterval, "completed") : (SweepRetryInterval, "skipped"); // fixed text: machine-readable codes
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            (delay, outcome) = (SweepRetryInterval, "failed"); // fixed text: machine-readable code
            logger.LogReconcilerSweepFailed(Namespace: id, Error: ex.GetType().Name, Retry: Format(delay));
        }

        nextSweep[ns] = Stopwatch.GetTimestamp() + (long)(delay.TotalSeconds * Stopwatch.Frequency);
        logger.LogReconcileSweepScheduled(id, Format(delay), outcome);
    }

    private static string Format(TimeSpan span) => span.ToString("c", System.Globalization.CultureInfo.InvariantCulture);
}
