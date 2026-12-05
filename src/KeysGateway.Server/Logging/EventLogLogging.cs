using Microsoft.Extensions.Logging.EventLog;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Sets the source of the Windows Event Log output. .NET writes to the Event Log on Windows (Warning and above unless
/// <c>Logging:EventLog:LogLevel</c> says otherwise); without this, the source would be ".NET Runtime" when running in
/// a console and the application name when running as a service. A source must be registered by an administrator
/// (the installer does it); a service account cannot create it.
/// </summary>
internal static class EventLogLogging
{
    /// <summary>The configuration key of the source name.</summary>
    public const string SourceNameKey = "Logging:EventLog:SourceName"; // fixed text: configuration path

    /// <summary>The source name used when none is configured.</summary>
    public const string DefaultSourceName = "KeysGateway"; // fixed text: Event Log source

    /// <summary>Sets the Event Log source from <c>Logging:EventLog:SourceName</c> (default <c>KeysGateway</c>).</summary>
    /// <param name="services">The services.</param>
    /// <param name="configuration">The configuration root.</param>
    /// <returns>The source name.</returns>
    public static string ConfigureEventLogSource(this IServiceCollection services, IConfiguration configuration)
    {
        string source = configuration[SourceNameKey] is { Length: > 0 } configured && !string.IsNullOrWhiteSpace(configured)
            ? configured.Trim()
            : DefaultSourceName;

        // After every other setup: the Windows service integration fills in the application name if the source is empty.
        if (OperatingSystem.IsWindows())
        {
            SetSource(services, source);
        }

        return source;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void SetSource(IServiceCollection services, string source)
        => services.PostConfigure<EventLogSettings>(settings => settings.SourceName = source);
}
