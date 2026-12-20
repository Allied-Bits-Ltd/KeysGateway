using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

using KeysGateway.Core;
using KeysGateway.Core.Admin;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Server.Admin;

/// <summary>
/// The offline administration commands (<c>KeysGateway.Server admin …</c>): backup, consistency check and metadata
/// rebuild. They read the same configuration as the server.
/// </summary>
/// <remarks>
/// Exit codes: 0 success; 1 failure or errors found; 2 usage or configuration error; 3 completed, but the result
/// needs review (warnings, or a rebuild with skipped records or conflicts).
/// </remarks>
internal static class AdminCommands
{
    public const int Ok = 0;
    public const int Failed = 1;
    public const int Usage = 2;
    public const int Review = 3;

    /// <summary>Gets the usage text of the admin commands.</summary>
    public static string Help => ServerMessages.AdminHelp.CurrentValue.ReplaceLineEndings();

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(), new NamespaceIdConverter() },
    };

    /// <summary>Runs an admin command.</summary>
    /// <param name="args">The arguments after <c>admin</c>, without host options.</param>
    /// <param name="config">The gateway configuration.</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="output">Standard output (reports).</param>
    /// <param name="error">Standard error (problems).</param>
    /// <param name="loggers">The logger factory (the audit trail of the rebuild).</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>The exit code.</returns>
    public static async Task<int> RunAsync(
        IReadOnlyList<string> args, GatewayConfiguration config, Func<string, string?> environment, TextWriter output, TextWriter error, ILoggerFactory loggers, CancellationToken ct)
    {
        if (args.Count == 0 || args[0] is "help" or "--help" or "-h")
        {
            await output.WriteLineAsync(Help).ConfigureAwait(false);
            return args.Count == 0 ? Usage : Ok;
        }

        Options options;
        try
        {
            options = Options.Parse(args.Skip(1), args[0] switch
            {
                "backup" => ["--out"],
                "check" => ["--namespace", "--json", "--deep"],
                "rebuild-metadata" => ["--namespace", "--target", "--report", "--listing-delay", "--passes"],
                _ => throw new AdminUsageException(ServerMessages.AdminUnknownCommand.Filled(args[0])),
            });
        }
        catch (AdminUsageException ex)
        {
            await error.WriteLineAsync(ex.Message + Environment.NewLine + ServerMessages.AdminRunHelp.Filled(CommandLines.AdminHelp)).ConfigureAwait(false);
            return Usage;
        }

        ILogger logger = loggers.CreateLogger(typeof(AdminCommands).FullName!);
        long started = Stopwatch.GetTimestamp();
        List<string> optionNames = options.Names();
        logger.LogAdminCommandStarted(args[0], optionNames.Count == 0 ? "-" : string.Join(", ", optionNames));
        GatewayRuntime runtime;
        try
        {
            runtime = await GatewayComposer.BuildAsync(config, environment, ct, checkHealth: false, loggers: loggers).ConfigureAwait(false);
        }
        catch (GatewayConfigurationException ex)
        {
            // A busy or locked database is no configuration error: the command failed, and may succeed later.
            int code = ex.Retryable ? Failed : Usage;
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            logger.LogAdminCommandCompleted(args[0], code, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return code;
        }

        int exitCode = Failed;
        try
        {
            exitCode = args[0] switch
            {
                "backup" => await BackupAsync(runtime, options, output, error, ct).ConfigureAwait(false),
                "check" => await CheckAsync(runtime, options, output, error, loggers, ct).ConfigureAwait(false),
                _ => await RebuildAsync(runtime, options, output, error, loggers, ct).ConfigureAwait(false),
            };
            return exitCode;
        }
        catch (AdminUsageException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            exitCode = Usage;
            return Usage;
        }
        finally
        {
            logger.LogAdminCommandCompleted(args[0], exitCode, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            foreach (IDisposable d in runtime.Disposables)
            {
                d.Dispose();
            }
        }
    }

    private static async Task<int> BackupAsync(GatewayRuntime runtime, Options options, TextWriter output, TextWriter error, CancellationToken ct)
    {
        string directory = Path.GetFullPath(options.Required("--out"));
        OwnerOnlyFiles.CreateDirectory(directory);
        string stamp = DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        int failures = 0;

        foreach ((string name, IMetadataStore store) in runtime.MetadataStores.OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            if (store is SqliteMetadataStore sqlite)
            {
                failures += await TryBackupAsync(ServerMessages.AdminMetadataStore.Filled(name), Path.Combine(directory, $"admin-metadata-{name}-{stamp}.db"), sqlite.BackupToAsync, output, error, ct).ConfigureAwait(false);
            }
            else
            {
                await output.WriteLineAsync(ServerMessages.AdminNotBackedUp.Filled(ServerMessages.AdminMetadataStore.Filled(name), Describe(store))).ConfigureAwait(false);
            }
        }

        foreach ((string name, IMaterialStore store) in runtime.MaterialStores.OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            if ((store is Core.Storage.CachingMaterialStore cached ? cached.Inner : store) is SqliteMaterialStore sqlite)
            {
                failures += await TryBackupAsync(ServerMessages.AdminMaterialStore.Filled(name), Path.Combine(directory, $"admin-material-{name}-{stamp}.db"), sqlite.BackupToAsync, output, error, ct).ConfigureAwait(false);
            }
            else
            {
                await output.WriteLineAsync(ServerMessages.AdminBackendBackup.Filled(ServerMessages.AdminMaterialStore.Filled(name), Describe(store))).ConfigureAwait(false);
            }
        }

        return failures == 0 ? Ok : Failed;
    }

    private static async Task<int> TryBackupAsync(string what, string file, Func<string, CancellationToken, Task> backup, TextWriter output, TextWriter error, CancellationToken ct)
    {
        try
        {
            await backup(file, ct).ConfigureAwait(false);
            await output.WriteLineAsync(ServerMessages.AdminBackedUp.Filled(what, file)).ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or StorageUnavailableException or Microsoft.Data.Sqlite.SqliteException)
        {
            await error.WriteLineAsync(ServerMessages.AdminBackupFailed.Filled(what, ex.Message)).ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> CheckAsync(GatewayRuntime runtime, Options options, TextWriter output, TextWriter error, ILoggerFactory loggers, CancellationToken ct)
    {
        ILogger logger = loggers.CreateLogger(typeof(MetadataConsistencyChecker));
        List<GatewayNamespace> namespaces = options.All("--namespace").Count == 0
            ? [.. runtime.Registry.Namespaces.OrderBy(n => n.Id.Value, StringComparer.Ordinal)]
            : [.. options.All("--namespace").Select(n => Namespace(runtime, n))];

        List<ConsistencyReport> reports = [];
        foreach (GatewayNamespace ns in namespaces)
        {
            ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(ns, options.Flag("--deep"), logger, ct).ConfigureAwait(false);
            reports.Add(report);
            string objects = report.Objects.Count == 0 ? "0" : string.Join(", ", report.Objects.OrderBy(o => o.Key, StringComparer.Ordinal).Select(o => $"{o.Value} {o.Key.ToLowerInvariant()}"));
            int objectCount = report.Objects.Values.Sum();
            await output.WriteLineAsync(report.Deep
                ? ServerMessages.AdminCheckSummaryDeep.Filled(
                    ns.Id.Value, objects, objectCount, report.RecoveredObjects, report.NameEntries, report.KvContainers, report.KvVersions, report.MaterialRecords, report.MaterialVerified, report.Errors, report.Warnings)
                : ServerMessages.AdminCheckSummary.Filled(
                    ns.Id.Value, objects, objectCount, report.RecoveredObjects, report.NameEntries, report.KvContainers, report.KvVersions, report.MaterialRecords, report.Errors, report.Warnings)).ConfigureAwait(false);
            if (report.RootKeyCheck is { } check)
            {
                string line = ns.Options.RootKeyCheck is null
                    ? ServerMessages.AdminRootKeyCheckNotPinned.Filled(check, nameof(NamespaceConfiguration.RootKeyCheck))
                    : ServerMessages.AdminRootKeyCheckPinned.Filled(check);
                await output.WriteLineAsync("  " + line).ConfigureAwait(false);
            }

            foreach (ConsistencyFinding f in report.Findings)
            {
                await output.WriteLineAsync($"  {f.Severity.ToString().ToUpperInvariant(),-7} {f.Code,-20} {f.Subject}  {f.Message}").ConfigureAwait(false);
            }
        }

        if (options.Single("--json") is { } json)
        {
            await WriteReportAsync(runtime, json, JsonSerializer.Serialize(reports, Json), ct).ConfigureAwait(false);
        }

        if (reports.Any(r => r.Errors > 0))
        {
            await error.WriteLineAsync(ServerMessages.AdminConsistencyErrors.CurrentValue).ConfigureAwait(false);
            return Failed;
        }

        return reports.Any(r => r.Warnings > 0) ? Review : Ok;
    }

    private static async Task<int> RebuildAsync(GatewayRuntime runtime, Options options, TextWriter output, TextWriter error, ILoggerFactory loggers, CancellationToken ct)
    {
        GatewayNamespace ns = Namespace(runtime, options.Required("--namespace"));
        string target = Path.GetFullPath(options.Required("--target"));
        StringComparison pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (runtime.MetadataStores.Values.OfType<SqliteMetadataStore>().Any(s => string.Equals(s.DatabasePath, target, pathComparison)))
        {
            throw new AdminUsageException(ServerMessages.AdminTargetIsConfiguredStore.CurrentValue);
        }

        if (File.Exists(target) && new FileInfo(target).Length > 0)
        {
            throw new AdminUsageException(ServerMessages.AdminTargetExists.Filled(target));
        }

        MetadataRebuilder rebuilder = new(TimeProvider.System, loggers.CreateLogger("KeysGateway.Admin.Rebuild"))
        {
            ListingPassDelay = TimeSpan.FromSeconds(options.Number("--listing-delay", 30, 0, 3600)),
            MaxListingPasses = options.Number("--passes", 5, 2, 100),
        };

        using SqliteMetadataStore store = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = target }, ct).ConfigureAwait(false);
        RebuildReport report;
        try
        {
            report = await rebuilder.RebuildAsync(ns with { Metadata = store }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or GatewayException or StorageUnavailableException)
        {
            await error.WriteLineAsync(ServerMessages.AdminRebuildFailed.Filled(ex.Message)).ConfigureAwait(false);
            return Failed;
        }

        string reportPath = Path.GetFullPath(options.Single("--report") ?? target + ".rebuild-report.json");
        await WriteReportAsync(runtime, reportPath, JsonSerializer.Serialize(report, Json), ct).ConfigureAwait(false);
        await output.WriteLineAsync(ServerMessages.AdminRebuildSummary.Filled(
            ns.Id.Value, report.Objects.Count, report.KvSecrets.Count, target, report.MaterialRecords, report.ListingPasses, report.SkippedDestroyed.Count, report.SkippedPendingDeletion.Count, report.FailedVerification.Count, report.Conflicts.Count)).ConfigureAwait(false);
        if (report.Warnings.Count > 0)
        {
            await output.WriteLineAsync(ServerMessages.AdminRebuildWarnings.Filled(report.Warnings.Count)).ConfigureAwait(false);
        }

        await output.WriteLineAsync(ServerMessages.AdminRebuildReport.Filled(reportPath)).ConfigureAwait(false);
        await output.WriteLineAsync(ServerMessages.AdminRebuildRecoveredState.CurrentValue).ConfigureAwait(false);
        await output.WriteLineAsync(ServerMessages.AdminRebuildNewRootKey.Filled(
            report.RootKeyCheck, GatewayComposer.Setting(nameof(GatewayConfiguration.Namespaces), ns.Id.Value, nameof(NamespaceConfiguration.RootKeyCheck)))).ConfigureAwait(false);
        await output.WriteLineAsync(ServerMessages.AdminRebuildNext.Filled(
            CommandLines.AdminCheck, GatewayComposer.Setting(nameof(GatewayConfiguration.MetadataStores), "<name>", nameof(MetadataStoreConfiguration.Path)))).ConfigureAwait(false);
        return report.FailedVerification.Count + report.Conflicts.Count + report.Warnings.Count == 0 ? Ok : Review;
    }

    // Reports are new files, readable by the owner only, and never a configured database.
    private static async Task WriteReportAsync(GatewayRuntime runtime, string path, string json, CancellationToken ct)
    {
        string full = Path.GetFullPath(path);
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        IEnumerable<string> stores = runtime.MetadataStores.Values.OfType<SqliteMetadataStore>().Select(s => s.DatabasePath)
            .Concat(runtime.MaterialStores.Values.Select(s => s is Core.Storage.CachingMaterialStore cached ? cached.Inner : s).OfType<SqliteMaterialStore>().Select(s => s.DatabasePath));
        if (stores.Any(s => full.StartsWith(s, comparison)))
        {
            throw new AdminUsageException(ServerMessages.AdminReportOverDatabase.Filled(full));
        }

        try
        {
            await OwnerOnlyFiles.WriteNewTextAsync(full, json, ct).ConfigureAwait(false);
        }
        catch (IOException ex) when (File.Exists(full))
        {
            throw new AdminUsageException(ServerMessages.AdminReportExists.Filled(full), ex);
        }
    }

    private static GatewayNamespace Namespace(GatewayRuntime runtime, string id)
        => NamespaceId.TryParse(id, out NamespaceId nsId) && runtime.Registry.Namespaces.FirstOrDefault(n => n.Id == nsId) is { } ns
            ? ns
            : throw new AdminUsageException(ServerMessages.AdminNamespaceNotConfigured.Filled(id));

    private static string Describe(object store) => store switch
    {
        InMemoryMetadataStore or InMemoryMaterialStore => ServerMessages.AdminInMemoryStore.CurrentValue,
        Core.Storage.CachingMaterialStore c => Describe(c.Inner),
        IMaterialStore m => m.Capabilities.ProviderName,
        IMetadataStore m => m.Capabilities.ProviderName,
        _ => store.GetType().Name,
    };

    private sealed class Options
    {
        private readonly Dictionary<string, List<string>> values = new(StringComparer.Ordinal);
        private readonly HashSet<string> flags = new(StringComparer.Ordinal);

        public static Options Parse(IEnumerable<string> args, IReadOnlyCollection<string> allowed)
        {
            Options options = new();
            using IEnumerator<string> e = args.GetEnumerator();
            while (e.MoveNext())
            {
                string name = e.Current;
                if (!allowed.Contains(name, StringComparer.Ordinal))
                {
                    throw new AdminUsageException(ServerMessages.AdminUnknownOption.Filled(name));
                }

                if (name == "--deep")
                {
                    options.flags.Add(name);
                    continue;
                }

                if (!e.MoveNext())
                {
                    throw new AdminUsageException(ServerMessages.AdminOptionNeedsValue.Filled(name));
                }

                if (!options.values.TryGetValue(name, out List<string>? list))
                {
                    list = [];
                    options.values[name] = list;
                }

                list.Add(e.Current);
            }

            return options;
        }

        public string Required(string name) => Single(name) ?? throw new AdminUsageException(ServerMessages.AdminOptionRequired.Filled(name));

        public string? Single(string name) => values.TryGetValue(name, out List<string>? list)
            ? list.Count == 1 ? list[0] : throw new AdminUsageException(ServerMessages.AdminOptionRepeated.Filled(name))
            : null;

        public List<string> All(string name) => values.TryGetValue(name, out List<string>? list) ? list : [];

        public List<string> Names() => [.. values.Keys.Concat(flags).Order(StringComparer.Ordinal)];

        public bool Flag(string name) => flags.Contains(name);

        public int Number(string name, int fallback, int min, int max)
        {
            if (Single(name) is not { } text)
            {
                return fallback;
            }

            return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value >= min && value <= max
                ? value
                : throw new AdminUsageException(ServerMessages.AdminOptionNotNumber.Filled(name, min, max));
        }
    }

    private sealed class NamespaceIdConverter : JsonConverter<NamespaceId>
    {
        public override NamespaceId Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => NamespaceId.Parse(reader.GetString() ?? string.Empty);

        public override void Write(Utf8JsonWriter writer, NamespaceId value, JsonSerializerOptions options)
            => writer.WriteStringValue(value.Value);
    }
}
