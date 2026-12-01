using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

using KeysGateway.Core;
using KeysGateway.Core.Admin;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Server.Configuration;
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

    public const string Help = """
        Administration commands (offline; they read the server's configuration):

          admin backup --out <directory>
              Online backup of every SQLite metadata store and SQLite material store. Cloud material stores rely on the
              backend's own backup and replication. Restore by stopping the gateway and copying a backup file over the
              database file (remove its -wal and -shm files first).

          admin check [--namespace <ns>]... [--deep] [--json <file>]
              Verifies metadata MACs, indexes and the links between metadata and material. --deep also decrypts every
              live material record (needs KEK unwrap rights; one unwrap per record).

          admin rebuild-metadata --namespace <ns> --target <new.db> [--report <file>] [--listing-delay <seconds>] [--passes <n>]
              Last resort after losing the metadata store: re-creates the namespace's metadata from the material records
              into a new, empty SQLite file. Review the report, then point MetadataStores:<name>:Path at the new file.

          Configuration overrides can be given as --KeysGateway:<key> <value>, and --contentRoot <dir> selects the
          directory that holds appsettings.json.

        Exit codes: 0 ok; 1 failed or errors found; 2 usage/configuration error; 3 done, but review the result.
        """;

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
                _ => throw new AdminUsageException($"Unknown admin command '{args[0]}'."),
            });
        }
        catch (AdminUsageException ex)
        {
            await error.WriteLineAsync(ex.Message + Environment.NewLine + "Run 'admin help' for usage.").ConfigureAwait(false);
            return Usage;
        }

        GatewayRuntime runtime;
        try
        {
            runtime = await GatewayComposer.BuildAsync(config, environment, ct, checkHealth: false).ConfigureAwait(false);
        }
        catch (GatewayConfigurationException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return Usage;
        }

        try
        {
            return args[0] switch
            {
                "backup" => await BackupAsync(runtime, options, output, error, ct).ConfigureAwait(false),
                "check" => await CheckAsync(runtime, options, output, error, ct).ConfigureAwait(false),
                _ => await RebuildAsync(runtime, options, output, error, loggers, ct).ConfigureAwait(false),
            };
        }
        catch (AdminUsageException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return Usage;
        }
        finally
        {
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
                failures += await TryBackupAsync($"metadata store '{name}'", Path.Combine(directory, $"admin-metadata-{name}-{stamp}.db"), sqlite.BackupToAsync, output, error, ct).ConfigureAwait(false);
            }
            else
            {
                await output.WriteLineAsync($"metadata store '{name}': {Describe(store)}, not backed up by this command").ConfigureAwait(false);
            }
        }

        foreach ((string name, IMaterialStore store) in runtime.MaterialStores.OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            if ((store is Core.Storage.CachingMaterialStore cached ? cached.Inner : store) is SqliteMaterialStore sqlite)
            {
                failures += await TryBackupAsync($"material store of backend '{name}'", Path.Combine(directory, $"admin-material-{name}-{stamp}.db"), sqlite.BackupToAsync, output, error, ct).ConfigureAwait(false);
            }
            else
            {
                await output.WriteLineAsync($"material store of backend '{name}': {Describe(store)}, relies on the backend's own backup and replication").ConfigureAwait(false);
            }
        }

        return failures == 0 ? Ok : Failed;
    }

    private static async Task<int> TryBackupAsync(string what, string file, Func<string, CancellationToken, Task> backup, TextWriter output, TextWriter error, CancellationToken ct)
    {
        try
        {
            await backup(file, ct).ConfigureAwait(false);
            await output.WriteLineAsync($"{what}: backed up to {file}").ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or StorageUnavailableException or Microsoft.Data.Sqlite.SqliteException)
        {
            await error.WriteLineAsync($"{what}: backup failed: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> CheckAsync(GatewayRuntime runtime, Options options, TextWriter output, TextWriter error, CancellationToken ct)
    {
        List<GatewayNamespace> namespaces = options.All("--namespace").Count == 0
            ? [.. runtime.Registry.Namespaces.OrderBy(n => n.Id.Value, StringComparer.Ordinal)]
            : [.. options.All("--namespace").Select(n => Namespace(runtime, n))];

        List<ConsistencyReport> reports = [];
        foreach (GatewayNamespace ns in namespaces)
        {
            ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(ns, options.Flag("--deep"), ct).ConfigureAwait(false);
            reports.Add(report);
            await output.WriteLineAsync(
                $"namespace {ns.Id.Value}: {(report.Objects.Count == 0 ? "0" : string.Join(", ", report.Objects.OrderBy(o => o.Key, StringComparer.Ordinal).Select(o => $"{o.Value} {o.Key.ToLowerInvariant()}")))} object(s), "
                + $"{report.RecoveredObjects} recovered, {report.NameEntries} name entr(ies), {report.KvContainers} KV secret(s) with {report.KvVersions} version(s), "
                + $"{report.MaterialRecords} material record(s){(report.Deep ? $", {report.MaterialVerified} verified" : string.Empty)}: "
                + $"{report.Errors} error(s), {report.Warnings} warning(s)").ConfigureAwait(false);
            if (report.RootKeyCheck is { } check)
            {
                await output.WriteLineAsync($"  root key check value {check}{(ns.Options.RootKeyCheck is null ? " (not pinned: set it as RootKeyCheck of this namespace)" : " (pinned)")}").ConfigureAwait(false);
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
            await error.WriteLineAsync("Consistency errors found.").ConfigureAwait(false);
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
            throw new AdminUsageException("The target is a configured metadata store; rebuild into a new file.");
        }

        if (File.Exists(target) && new FileInfo(target).Length > 0)
        {
            throw new AdminUsageException($"The target file '{target}' already exists; rebuild into a new file.");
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
            await error.WriteLineAsync($"The rebuild failed: {ex.Message}").ConfigureAwait(false);
            return Failed;
        }

        string reportPath = Path.GetFullPath(options.Single("--report") ?? target + ".rebuild-report.json");
        await WriteReportAsync(runtime, reportPath, JsonSerializer.Serialize(report, Json), ct).ConfigureAwait(false);
        await output.WriteLineAsync(
            $"namespace {ns.Id.Value}: {report.Objects.Count} object(s) and {report.KvSecrets.Count} KV secret(s) recovered into {target} "
            + $"from {report.MaterialRecords} material record(s) ({report.ListingPasses} listing passes); "
            + $"skipped {report.SkippedDestroyed.Count} destroyed and {report.SkippedPendingDeletion.Count} pending-deletion record(s); "
            + $"{report.FailedVerification.Count} failed verification; {report.Conflicts.Count} conflict(s).").ConfigureAwait(false);
        await output.WriteLineAsync($"Report: {reportPath} (it lists names and paths; store it like the metadata).").ConfigureAwait(false);
        await output.WriteLineAsync("Every recovered object is marked Recovered and has its creation-time state, names and groups; later changes are lost.").ConfigureAwait(false);
        await output.WriteLineAsync($"The rebuild created a new namespace root key. Its check value is {report.RootKeyCheck}: set it as Namespaces:{ns.Id.Value}:RootKeyCheck.").ConfigureAwait(false);
        await output.WriteLineAsync("Next: review the report, run 'admin check' with MetadataStores:<name>:Path pointing at the new file, then switch the gateway to it.").ConfigureAwait(false);
        return report.FailedVerification.Count + report.Conflicts.Count == 0 ? Ok : Review;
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
            throw new AdminUsageException($"Refusing to write a report over a configured database: {full}");
        }

        try
        {
            await OwnerOnlyFiles.WriteNewTextAsync(full, json, ct).ConfigureAwait(false);
        }
        catch (IOException ex) when (File.Exists(full))
        {
            throw new AdminUsageException($"The report file already exists: {full}", ex);
        }
    }

    private static GatewayNamespace Namespace(GatewayRuntime runtime, string id)
        => NamespaceId.TryParse(id, out NamespaceId nsId) && runtime.Registry.Namespaces.FirstOrDefault(n => n.Id == nsId) is { } ns
            ? ns
            : throw new AdminUsageException($"Namespace '{id}' is not configured.");

    private static string Describe(object store) => store switch
    {
        InMemoryMetadataStore or InMemoryMaterialStore => "in memory (development only)",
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
                    throw new AdminUsageException($"Unknown option '{name}'.");
                }

                if (name == "--deep")
                {
                    options.flags.Add(name);
                    continue;
                }

                if (!e.MoveNext())
                {
                    throw new AdminUsageException($"Option '{name}' needs a value.");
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

        public string Required(string name) => Single(name) ?? throw new AdminUsageException($"Option '{name}' is required.");

        public string? Single(string name) => values.TryGetValue(name, out List<string>? list)
            ? list.Count == 1 ? list[0] : throw new AdminUsageException($"Option '{name}' is given more than once.")
            : null;

        public List<string> All(string name) => values.TryGetValue(name, out List<string>? list) ? list : [];

        public bool Flag(string name) => flags.Contains(name);

        public int Number(string name, int fallback, int min, int max)
        {
            if (Single(name) is not { } text)
            {
                return fallback;
            }

            return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value >= min && value <= max
                ? value
                : throw new AdminUsageException($"Option '{name}' must be a whole number from {min} to {max}.");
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
