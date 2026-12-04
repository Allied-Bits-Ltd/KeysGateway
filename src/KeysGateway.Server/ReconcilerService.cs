using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// Periodically abandons interrupted registrations and purges their orphaned material, and retires the material of
/// destroyed objects and destroyed KV versions according to the destroy policy, in every namespace. Safe to run on several instances; the work is idempotent.
/// </summary>
internal sealed class ReconcilerService : BackgroundService
{
    private readonly ManagedObjectService service;
    private readonly KvService kv;
    private readonly NamespaceRegistry registry;
    private readonly GatewayConfiguration config;
    private readonly ILogger<ReconcilerService> logger;

    public ReconcilerService(ManagedObjectService service, KvService kv, NamespaceRegistry registry, GatewayConfiguration config, ILogger<ReconcilerService> logger)
    {
        this.service = service;
        this.kv = kv;
        this.registry = registry;
        this.config = config;
        this.logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(config.ReconcileInterval);
        do
        {
            foreach (string id in config.Namespaces.Keys)
            {
                if (!NamespaceId.TryParse(id, out NamespaceId ns))
                {
                    continue;
                }

                try
                {
                    _ = registry.GetNamespace(ns);
                    int abandoned = await service.ReconcileAsync(ns, stoppingToken).ConfigureAwait(false);
                    if (abandoned > 0)
                    {
                        logger.LogReconcilerAbandoned(Namespace: id, Count: abandoned);
                    }

                    int retired = await service.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
                    if (retired > 0)
                    {
                        logger.LogReconcilerRetired(Namespace: id, Count: retired);
                    }

                    int retiredKv = await kv.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
                    if (retiredKv > 0)
                    {
                        logger.LogReconcilerRetiredKv(Namespace: id, Count: retiredKv);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogReconcilerFailed(Namespace: id, Error: ex.GetType().Name);
                }
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }
}
