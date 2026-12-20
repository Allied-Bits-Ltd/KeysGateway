using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Logging.Console;

namespace KeysGateway.Server;

/// <summary>
/// Integration with systemd (<c>Type=notify</c>): the start-up and shutdown notifications and the journal log format.
/// </summary>
internal static class SystemdIntegration
{
    /// <summary>The variable through which systemd gives a <c>Type=notify</c> service its notification socket.</summary>
    internal const string NotifySocketVariable = "NOTIFY_SOCKET"; // fixed text: systemd environment variable

    /// <summary>
    /// Adds the systemd lifetime when the process runs as a systemd service. <c>UseSystemd</c> recognises systemd by
    /// reading <c>/proc/&lt;parent&gt;/comm</c>, which <c>ProtectProc=invisible</c> in the packaged unit hides from the
    /// service user; the service would then never report that it is ready, and systemd would stop it after
    /// <c>TimeoutStartSec</c>. The notification socket systemd sets for the service counts as well.
    /// </summary>
    /// <param name="services">The host's services.</param>
    internal static void Add(IServiceCollection services) =>
        Add(services, OperatingSystem.IsLinux(), SystemdHelpers.IsSystemdService(), Environment.GetEnvironmentVariable(NotifySocketVariable));

    /// <summary>The testable core of <see cref="Add(IServiceCollection)"/>.</summary>
    /// <param name="services">The host's services.</param>
    /// <param name="isLinux">Whether the process runs on Linux.</param>
    /// <param name="parentIsSystemd">Whether <c>UseSystemd</c>'s own check recognised systemd as the parent process.</param>
    /// <param name="notifySocket">The value of <c>NOTIFY_SOCKET</c>, if any.</param>
    internal static void Add(IServiceCollection services, bool isLinux, bool parentIsSystemd, string? notifySocket)
    {
        if (!isLinux || (!parentIsSystemd && string.IsNullOrEmpty(notifySocket)))
        {
            return;
        }

        // What UseSystemd registers when it recognises systemd.
        services.Configure<ConsoleLoggerOptions>(o => o.FormatterName = ConsoleFormatterNames.Systemd);
        services.TryAddSingleton<ISystemdNotifier, SystemdNotifier>();
        services.Replace(ServiceDescriptor.Singleton<IHostLifetime, SystemdLifetime>());
    }
}
