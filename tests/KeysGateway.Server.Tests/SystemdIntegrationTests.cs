using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Systemd;

namespace KeysGateway.Server.Tests;

/// <summary>When the server takes the systemd lifetime (Type=notify readiness).</summary>
public sealed class SystemdIntegrationTests
{
    [Theory]
    // ProtectProc=invisible hides the parent process; the notification socket alone must be enough.
    [InlineData(false, "/run/systemd/notify")]
    [InlineData(true, null)]
    [InlineData(true, "/run/systemd/notify")]
    public void The_systemd_lifetime_is_used_under_systemd(bool parentIsSystemd, string? notifySocket)
    {
        ServiceCollection services = new();
        services.AddSingleton<IHostLifetime, OtherLifetime>();

        SystemdIntegration.Add(services, isLinux: true, parentIsSystemd, notifySocket);

        ServiceDescriptor lifetime = Assert.Single(services, d => d.ServiceType == typeof(IHostLifetime));
        Assert.Equal(typeof(SystemdLifetime), lifetime.ImplementationType);
        Assert.Contains(services, d => d.ServiceType == typeof(ISystemdNotifier));
    }

    [Theory]
    [InlineData(true, false, null)]
    [InlineData(true, false, "")]
    [InlineData(false, true, "/run/systemd/notify")]
    public void The_lifetime_is_unchanged_elsewhere(bool isLinux, bool parentIsSystemd, string? notifySocket)
    {
        ServiceCollection services = new();
        services.AddSingleton<IHostLifetime, OtherLifetime>();

        SystemdIntegration.Add(services, isLinux, parentIsSystemd, notifySocket);

        ServiceDescriptor lifetime = Assert.Single(services, d => d.ServiceType == typeof(IHostLifetime));
        Assert.Equal(typeof(OtherLifetime), lifetime.ImplementationType);
        Assert.DoesNotContain(services, d => d.ServiceType == typeof(ISystemdNotifier));
    }

    private sealed class OtherLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
