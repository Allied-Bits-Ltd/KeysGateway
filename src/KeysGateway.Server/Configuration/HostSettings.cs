using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// ASP.NET Core settings outside the <c>KeysGateway</c> section that would change the gateway's listeners or the client
/// address it trusts. The gateway detaches Kestrel from configuration and binds only
/// <c>KeysGateway:Vault:Url</c> and <c>KeysGateway:Health:Url</c>; these settings would otherwise add plain-HTTP
/// listeners for the whole Vault API, replace the gateway's own, or make <c>X-Forwarded-For</c> the audited address.
/// They are refused at start-up so that a configuration that relies on them fails visibly.
/// </summary>
internal static class HostSettings
{
    private const string LogPathSetting = "Logging:File:Path"; // fixed text: configuration path

    /// <summary>The configuration sections of Kestrel's own endpoints.</summary>
    private static readonly string[] KestrelSections = ["Kestrel:Endpoints", "Kestrel:EndpointDefaults", "Kestrel:Certificates"]; // fixed text: ASP.NET Core configuration paths

    /// <summary>Checks the host configuration.</summary>
    /// <param name="configuration">The whole configuration (all sources, environment variables included).</param>
    /// <returns>The problems; empty when none of the refused settings is used.</returns>
    public static List<string> Validate(IConfiguration configuration)
    {
        List<string> errors = [];
        foreach (string section in KestrelSections)
        {
            if (configuration.GetSection(section).AsEnumerable().Any(pair => !string.IsNullOrEmpty(pair.Value)))
            {
                errors.Add(ServerMessages.ConfigHostListenerSetting.Filled(section));
            }
        }

        // ASPNETCORE_PREFERHOSTINGURLS or "preferHostingUrls": true would replace the gateway's listeners by "urls".
        // "config validate" uses a generic host, which sees the variables under their full names.
        if (IsTrue(configuration[WebHostDefaults.PreferHostingUrlsKey]) || IsTrue(configuration["ASPNETCORE_PREFERHOSTINGURLS"]))
        {
            errors.Add(ServerMessages.ConfigHostListenerSetting.Filled(WebHostDefaults.PreferHostingUrlsKey));
        }

        // ASPNETCORE_FORWARDEDHEADERS_ENABLED: true makes X-Forwarded-For the client address of the audit trail and of
        // the unauthenticated rate limit.
        if (IsTrue(configuration["FORWARDEDHEADERS_ENABLED"]) || IsTrue(configuration["ASPNETCORE_FORWARDEDHEADERS_ENABLED"]))
        {
            errors.Add(ServerMessages.ConfigForwardedHeadersRefused.Filled("ASPNETCORE_FORWARDEDHEADERS_ENABLED"));
        }

        return errors;
    }

    /// <summary>
    /// Refuses a log file (<c>Logging:File:Path</c>) that is, or would roll over onto, a file the gateway keeps: a
    /// database with its <c>-wal</c>, <c>-shm</c> and <c>-journal</c> files, a backup folder, a pepper file, a
    /// certificate, key or CA file, or a configuration file (<c>appsettings*.json</c> and every other JSON or INI source
    /// of the configuration). Those would be appended to, rolled or deleted. The rolled-over files are named as
    /// <see cref="Logging.FileLoggerProvider"/> names them: <c>gateway.log</c> rolls over to <c>gateway.1.log</c>,
    /// <c>gateway.2.log</c> and so on, in the same folder.
    /// </summary>
    /// <param name="configuration">The whole configuration.</param>
    /// <param name="config">The bound gateway configuration (paths resolved).</param>
    /// <param name="contentRoot">The content root.</param>
    /// <returns>The problems.</returns>
    public static List<string> ValidateLogPath(IConfiguration configuration, GatewayConfiguration config, string contentRoot)
    {
        List<string> errors = [];
        string? configured = configuration[LogPathSetting];
        if (string.IsNullOrWhiteSpace(configured))
        {
            return errors;
        }

        string log;
        try
        {
            log = Path.GetFullPath(configured, contentRoot);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return errors; // reported by the file log's own validation
        }

        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string logStem = Path.GetFileNameWithoutExtension(log);
        string logExtension = Path.GetExtension(log);
        if (logStem.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) && string.Equals(logExtension, ".json", StringComparison.OrdinalIgnoreCase))
        {
            // appsettings*.json, or a name that rolls over onto one (appsettings.json rolls to appsettings.1.json).
            errors.Add(ServerMessages.ConfigLogPathOverlaps.Filled(LogPathSetting, configured, "appsettings*.json")); // fixed text: file name pattern
            return errors;
        }

        List<(string Setting, string? Path, bool Folder, bool Database)> kept =
        [
            (Setting(nameof(GatewayConfiguration.Vault), nameof(VaultConfiguration.TokenPepperFile)), config.Vault.TokenPepperFile, false, false),
            (Setting(nameof(GatewayConfiguration.Kmip), nameof(KmipConfiguration.CredentialPepperFile)), config.Kmip.CredentialPepperFile, false, false),
            (Setting(nameof(GatewayConfiguration.Vault), nameof(VaultConfiguration.CertificatePath)), config.Vault.CertificatePath, false, false),
            (Setting(nameof(GatewayConfiguration.Vault), nameof(VaultConfiguration.CertificateKeyPath)), config.Vault.CertificateKeyPath, false, false),
            (Setting(nameof(GatewayConfiguration.Kmip), nameof(KmipConfiguration.CertificatePath)), config.Kmip.CertificatePath, false, false),
            (Setting(nameof(GatewayConfiguration.Kmip), nameof(KmipConfiguration.CertificateKeyPath)), config.Kmip.CertificateKeyPath, false, false),
        ];
        kept.AddRange(config.Kmip.TrustedClientCaPaths.Select(p => (Setting(nameof(GatewayConfiguration.Kmip), nameof(KmipConfiguration.TrustedClientCaPaths)), (string?)p, false, false)));
        kept.AddRange(config.MetadataStores.Select(m => (Setting("MetadataStores", m.Key), m.Value.Path, false, true)));
        kept.AddRange(config.Backends.Select(b => (Setting("Backends", b.Key), b.Value.Store.Path, false, true)));
        kept.AddRange(config.Backends.Select(b => (Setting("Backends", b.Key), b.Value.Store.BackupDirectory, true, false)));
        kept.AddRange(config.Backends.Select(b => (Setting("Backends", b.Key), b.Value.AzureCredential.CertificatePath, false, false)));
        foreach (string syslogFile in new[] { "CaFile", "ClientCertificatePath", "ClientCertificateKeyPath" }) // fixed text: configuration keys
        {
            kept.Add((Logging.SyslogOptions.SectionName + ":" + syslogFile, configuration[Logging.SyslogOptions.SectionName + ":" + syslogFile], false, false));
        }

        // The configuration files themselves, also those that do not exist yet (appsettings.{Environment}.json).
        if (configuration is IConfigurationRoot root)
        {
            foreach (FileConfigurationSource source in root.Providers.OfType<FileConfigurationProvider>().Select(p => p.Source))
            {
                if (source.FileProvider is Microsoft.Extensions.FileProviders.PhysicalFileProvider physical && !string.IsNullOrEmpty(source.Path))
                {
                    string file = Path.Combine(physical.Root, source.Path);
                    kept.Add((file, file, false, false));
                }
            }
        }

        foreach ((string setting, string? path, bool folder, bool database) in kept)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            string full;
            try
            {
                full = Path.GetFullPath(path, contentRoot);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue; // reported by the setting's own validation
            }

            bool clash = folder
                ? log.StartsWith(full.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, comparison)
                : (database ? DatabaseFiles(full) : [full]).Any(file => IsLogFile(file, log, logStem, logExtension, comparison));
            if (clash)
            {
                errors.Add(ServerMessages.ConfigLogPathOverlaps.Filled(LogPathSetting, configured, setting));
            }
        }

        return errors;
    }

    private static string Setting(string section, string key) => GatewayComposer.Setting(section, key);

    // A SQLite database and the files SQLite keeps next to it.
    private static string[] DatabaseFiles(string database) => [database, database + "-wal", database + "-shm", database + "-journal"]; // fixed text: SQLite file suffixes

    // Whether the file is the log file or one of its rolled-over files (stem.N.ext in the same folder).
    private static bool IsLogFile(string file, string log, string logStem, string logExtension, StringComparison comparison)
    {
        if (string.Equals(file, log, comparison))
        {
            return true;
        }

        if (!string.Equals(Path.GetDirectoryName(file), Path.GetDirectoryName(log), comparison))
        {
            return false;
        }

        string name = Path.GetFileName(file);
        if (name.Length <= logStem.Length + 1 + logExtension.Length
            || !name.StartsWith(logStem + ".", comparison)
            || !name.EndsWith(logExtension, comparison))
        {
            return false;
        }

        string index = name[(logStem.Length + 1)..(name.Length - logExtension.Length)];
        return index.All(char.IsAsciiDigit);
    }

    private static bool IsTrue(string? value) => bool.TryParse(value, out bool b) && b;
}
