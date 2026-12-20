using System.Text.RegularExpressions;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Binds the <c>KeysGateway</c> section and resolves its paths without letting a malformed value escape as an
/// exception: a value that does not convert to its setting's type becomes a
/// configuration problem. The problem names the setting only: the binder's own message contains the value, which may be
/// secret.
/// </summary>
internal static partial class ConfigurationBinding
{
    /// <summary>Binds and resolves the gateway configuration.</summary>
    /// <param name="configuration">The configuration root.</param>
    /// <param name="contentRoot">The content root that relative paths resolve against.</param>
    /// <param name="result">The bound configuration, or <see langword="null"/>.</param>
    /// <param name="problem">The problem, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when the section could be bound.</returns>
    public static bool TryBind(IConfiguration configuration, string contentRoot, out GatewayConfiguration? result, out string? problem)
    {
        GatewayConfiguration next = new();
        try
        {
            configuration.GetSection(GatewayConfiguration.SectionName).Bind(next);
            ConfigurationPaths.Resolve(next, contentRoot);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or OverflowException or ArgumentException or NotSupportedException or IOException)
        {
            result = null;
            problem = Describe(ex);
            return false;
        }

        result = next;
        problem = null;
        return true;
    }

    /// <summary>Describes a binding failure by the setting it concerns and the exception type, never the value.</summary>
    /// <param name="ex">The exception.</param>
    /// <returns>The description.</returns>
    public static string Describe(Exception ex)
    {
        // "Failed to convert configuration value '<value>' at '<path>' to type '<type>'": keep only the path.
        Match path = SettingPath().Match(ex.Message);
        string setting = path.Success ? path.Groups["path"].Value : GatewayConfiguration.SectionName;
        return ServerMessages.ConfigValueNotConvertible.Filled(setting, ex.GetType().Name);
    }

    // fixed text: the configuration binder's message format, matched to find the setting's path.
    [GeneratedRegex(@" at '(?<path>[A-Za-z0-9_:\-\.]{1,256})' to type ", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 100)]
    private static partial Regex SettingPath();
}
