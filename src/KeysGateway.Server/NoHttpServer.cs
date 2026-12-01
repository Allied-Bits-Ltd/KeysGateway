using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http.Features;

namespace KeysGateway.Server;

/// <summary>
/// The HTTP server used when no HTTP endpoint is configured (Vault API disabled and no Health:Url): it opens no port.
/// Without it Kestrel would fall back to its default address, http://localhost:5000, serving nothing anyone asked for.
/// </summary>
internal sealed class NoHttpServer : IServer
{
    public IFeatureCollection Features { get; } = new FeatureCollection();

    public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
        where TContext : notnull
        => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public void Dispose()
    {
    }
}
