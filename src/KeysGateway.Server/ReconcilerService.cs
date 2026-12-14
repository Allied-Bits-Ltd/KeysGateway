using System.Diagnostics;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Transit;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// Periodically abandons interrupted registrations and purges their orphaned material, and retires the material of
/// destroyed objects, destroyed KV versions and destroyed Transit key versions according to the destroy policy, in every
/// namespace. Safe to run on several instances; the work is idempotent.
/// </summary>
internal sealed class ReconcilerService : BackgroundService
{
    private readonly ManagedObjectService service;
    private readonly KvService kv;
    private readonly TransitService transit;
    private readonly NamespaceRegistry registry;
    private readonly GatewayConfiguration config;
    private readonly ILogger<ReconcilerService> logger;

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
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogReconcilerFailed(Namespace: id, Error: ex.GetType().Name);
            logger.LogReconcileNamespaceFailed(id, step, Stopwatch.GetElapsedTime(started).TotalMilliseconds, ex.GetType().Name);
            return false;
        }
    }
}
