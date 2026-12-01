using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Server.Configuration;

namespace KeysGateway.Server;

/// <summary>
/// Periodically abandons interrupted registrations and purges their orphaned material, and retires the material of
/// destroyed objects and destroyed KV versions according to the destroy policy, in every namespace. Safe to run on several instances; the work is idempotent.
/// </summary>
internal sealed partial class ReconcilerService : BackgroundService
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
                        LogAbandoned(id, abandoned);
                    }

                    int retired = await service.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
                    if (retired > 0)
                    {
                        LogRetired(id, retired);
                    }

                    int retiredKv = await kv.RetireDestroyedMaterialAsync(ns, stoppingToken).ConfigureAwait(false);
                    if (retiredKv > 0)
                    {
                        LogRetiredKv(id, retiredKv);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogFailed(id, ex.GetType().Name);
                }
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    [LoggerMessage(EventId = 5001, Level = LogLevel.Information, Message = "Reconciler abandoned {Count} interrupted registration(s) in namespace {Namespace}")]
    private partial void LogAbandoned(string @namespace, int count);

    [LoggerMessage(EventId = 5003, Level = LogLevel.Information, Message = "Reconciler advanced the material retirement of {Count} destroyed object(s) in namespace {Namespace}")]
    private partial void LogRetired(string @namespace, int count);

    [LoggerMessage(EventId = 5004, Level = LogLevel.Information, Message = "Reconciler advanced the material retirement of {Count} destroyed KV version(s) in namespace {Namespace}")]
    private partial void LogRetiredKv(string @namespace, int count);

    [LoggerMessage(EventId = 5002, Level = LogLevel.Warning, Message = "Reconciler failed in namespace {Namespace}: {Error}")]
    private partial void LogFailed(string @namespace, string error);
}
