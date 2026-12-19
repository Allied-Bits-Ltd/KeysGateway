using System.Globalization;

using KeysGateway.Localization;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

using Tlumach;

namespace KeysGateway.Server;

/// <summary>
/// Applies the configured language (<c>KeysGateway:Localization:Culture</c>) to the translation sets of all KeysGateway
/// assemblies. The language is one for the whole process and is set once, before any message is produced.
/// </summary>
internal static class GatewayLocalization
{
    /// <summary>The outcome of <see cref="Apply"/>.</summary>
    internal enum Outcome
    {
        /// <summary>No culture configured, or one with a translation: the messages are in the requested language.</summary>
        Applied,

        /// <summary>The culture name is not valid; the built-in (English) texts are used.</summary>
        InvalidCulture,

        /// <summary>The culture is valid but no translation set has a translation for it; the English texts are used.</summary>
        NoTranslation,
    }

    /// <summary>
    /// Gets the translation managers of every translation set. Each KeysGateway assembly with messages has one set; a
    /// test checks that none is missing here.
    /// </summary>
    internal static IReadOnlyList<TranslationManager> Managers { get; } =
    [
        global::KeysGateway.Translations.AbstractionsMessages.TranslationManager,
        global::KeysGateway.Core.Translations.CoreMessages.TranslationManager,
        global::KeysGateway.Kmip.Translations.KmipMessages.TranslationManager,
        global::KeysGateway.Vault.Translations.VaultMessages.TranslationManager,
        global::KeysGateway.Storage.Sql.Translations.SqlStorageMessages.TranslationManager,
        global::KeysGateway.Storage.Sqlite.Translations.SqliteStorageMessages.TranslationManager,
        global::KeysGateway.Backends.Aws.Translations.AwsMessages.TranslationManager,
        global::KeysGateway.Backends.Azure.Translations.AzureMessages.TranslationManager,
        global::KeysGateway.Licensing.Translations.LicensingMessages.TranslationManager,
        ServerMessages.TranslationManager,
    ];

    /// <summary>
    /// Reads the language settings from the sources the host reads them from (the appsettings files in the content
    /// root, environment variables, command line), so that the commands that run before the host is built are
    /// localized too.
    /// </summary>
    /// <param name="args">The command line.</param>
    /// <returns>The settings; defaults if they cannot be read.</returns>
    internal static LocalizationConfiguration ReadSettings(string[] args) => ReadSettings(args, Environment.GetEnvironmentVariable);

    /// <summary>Reads the language settings with the given environment variable lookup.</summary>
    /// <param name="args">The command line.</param>
    /// <param name="getEnvironmentVariable">The environment variable lookup (the host's variables when running).</param>
    /// <returns>The settings; defaults if they cannot be read.</returns>
    internal static LocalizationConfiguration ReadSettings(string[] args, Func<string, string?> getEnvironmentVariable)
    {
        string environment = OptionValue(args, "--environment")
            ?? getEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
            ?? getEnvironmentVariable("DOTNET_ENVIRONMENT")
            ?? Environments.Production;
        try
        {
            IConfiguration configuration = new ConfigurationBuilder()
                .SetBasePath(ContentRoot(args, getEnvironmentVariable))
                .AddJsonFile("appsettings.json", optional: true)
                .AddJsonFile($"appsettings.{environment}.json", optional: true)
                .AddEnvironmentVariables()
                .AddCommandLine(args)
                .Build();
            LocalizationConfiguration settings = new();
            configuration.GetSection($"{GatewayConfiguration.SectionName}:{nameof(GatewayConfiguration.Localization)}").Bind(settings);
            return settings;
        }
        catch (Exception ex) when (ex is FormatException or InvalidDataException or IOException or InvalidOperationException)
        {
            // A broken file or value is reported by the host itself when it reads the configuration.
            return new LocalizationConfiguration();
        }
    }

    /// <summary>
    /// Gets the content root the host will use: <c>--contentRoot</c> (as <c>--contentRoot dir</c> or
    /// <c>--contentRoot=dir</c>), else <c>ASPNETCORE_CONTENTROOT</c>, else <c>DOTNET_CONTENTROOT</c> (the host reads both
    /// prefixes; the ASP.NET Core one wins), else the current directory. Like the host, a relative root is resolved
    /// against the application's base directory, not the current directory.
    /// </summary>
    private static string ContentRoot(string[] args, Func<string, string?> getEnvironmentVariable)
    {
        string? root = OptionValue(args, "--contentRoot");
        root ??= getEnvironmentVariable("ASPNETCORE_CONTENTROOT");
        root = string.IsNullOrWhiteSpace(root) ? getEnvironmentVariable("DOTNET_CONTENTROOT") : root;
        return string.IsNullOrWhiteSpace(root) ? Directory.GetCurrentDirectory() : Path.GetFullPath(root, AppContext.BaseDirectory);
    }

    /// <summary>Gets the last value of a host option given as <c>--name value</c> or <c>--name=value</c>.</summary>
    private static string? OptionValue(string[] args, string name)
    {
        string? value = null;
        bool valueNext = false;
        foreach (string arg in args)
        {
            if (valueNext)
            {
                value = arg;
                valueNext = false;
            }
            else if (string.Equals(arg, name, StringComparison.OrdinalIgnoreCase))
            {
                valueNext = true;
            }
            else if (arg.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
            {
                value = arg[(name.Length + 1)..];
            }
        }

        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    /// <summary>Sets the language of every translation set and of the texts sent to clients.</summary>
    /// <param name="cultureName">The culture name; empty for the built-in texts.</param>
    /// <param name="localizeProtocol">Whether texts sent to clients use the culture too (otherwise English).</param>
    /// <returns>Whether the culture was applied.</returns>
    internal static Outcome Apply(string? cultureName, bool localizeProtocol = false)
    {
        CultureInfo culture = CultureInfo.InvariantCulture;
        Outcome outcome = Outcome.Applied;
        if (!string.IsNullOrWhiteSpace(cultureName))
        {
            try
            {
                culture = CultureInfo.GetCultureInfo(cultureName.Trim());
                if (!HasTranslation(culture))
                {
                    outcome = Outcome.NoTranslation;
                }
            }
            catch (CultureNotFoundException)
            {
                outcome = Outcome.InvalidCulture;
            }
        }

        foreach (TranslationManager manager in Managers)
        {
            manager.CurrentCulture = culture;
        }

        MessageLanguages.Set(culture, localizeProtocol);
        return outcome;
    }

    /// <summary>Gets the warning for an outcome other than <see cref="Outcome.Applied"/>.</summary>
    /// <param name="outcome">The outcome of <see cref="Apply"/>.</param>
    /// <param name="cultureName">The configured culture name.</param>
    /// <returns>The warning, or <see langword="null"/>.</returns>
    internal static string? Warning(Outcome outcome, string? cultureName) => outcome switch
    {
        Outcome.InvalidCulture => ServerMessages.LocalizationInvalidCulture.Filled(cultureName ?? string.Empty),
        Outcome.NoTranslation => ServerMessages.LocalizationNoTranslation.Filled(cultureName ?? string.Empty),
        _ => null,
    };

    private static bool HasTranslation(CultureInfo culture)
    {
        string name = culture.Name;
        int dash = name.IndexOf('-', StringComparison.Ordinal);
        string language = dash < 0 ? name : name[..dash];
        foreach (TranslationManager manager in Managers)
        {
            List<string> available = [.. manager.ListCulturesInConfiguration()];
            if (manager.DefaultConfiguration?.DefaultFileLocale is { } defaultLocale)
            {
                available.Add(defaultLocale);
            }

            if (available.Exists(c => string.Equals(c, name, StringComparison.OrdinalIgnoreCase) || string.Equals(c, language, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }
}
