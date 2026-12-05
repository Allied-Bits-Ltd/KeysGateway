using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Logging;

/// <summary>Binds a logging section, reporting a value of the wrong type as a configuration problem.</summary>
internal static class LoggingBinding
{
    /// <summary>Binds <paramref name="section"/> to <paramref name="options"/>.</summary>
    /// <typeparam name="T">The options type.</typeparam>
    /// <param name="configuration">The configuration root.</param>
    /// <param name="section">The section path.</param>
    /// <param name="options">The options to fill.</param>
    /// <param name="errors">Receives the problem when a value cannot be converted.</param>
    /// <returns>Whether the section was bound.</returns>
    public static bool TryBind<T>(IConfiguration configuration, string section, T options, List<string> errors)
        where T : class
    {
        try
        {
            configuration.GetSection(section).Bind(options);
            return true;
        }
        catch (InvalidOperationException ex)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(section, ex.Message));
            return false;
        }
    }
}
