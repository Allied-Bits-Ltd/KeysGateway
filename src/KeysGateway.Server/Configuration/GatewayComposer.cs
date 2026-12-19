using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Health;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Protection;
using KeysGateway.Server.Translations;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite;
using KeysGateway.Vault;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Validates the configuration and builds stores, protectors, namespaces and endpoint options. Every problem is
/// collected and reported together. Production mode refuses development components, plain HTTP and missing secrets.
/// </summary>
internal static class GatewayComposer
{
    private const string Kmip = nameof(GatewayConfiguration.Kmip);

    /// <summary>The largest KMIP idle timeout that can be configured (7 days), apart from 0 (no idle timeout).</summary>
    private const int MaxIdleTimeoutSeconds = 7 * 24 * 3600;
    private const string Vault = nameof(GatewayConfiguration.Vault);

    // SQLite primary result codes (https://sqlite.org/rescode.html) of problems that may be gone at the next start.
    private const int SqliteBusy = 5;
    private const int SqliteLocked = 6;
    private const int SqliteNoMemory = 7;
    private const int SqliteIoError = 10;
    private const int SqliteFull = 13;

    /// <summary>
    /// Checks everything about the configuration that needs no store, database or network: required settings, types,
    /// namespaces, mounts, rules, ports, the certificate, CA and pepper files (read, never created), and the Production
    /// mode rules. Nothing is created or opened. <see cref="BuildAsync"/> runs it first, so that it is the one source of
    /// these checks.
    /// </summary>
    /// <param name="config">The configuration.</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <returns>Every problem found; empty if the configuration passes.</returns>
    public static IReadOnlyList<string> Validate(GatewayConfiguration config, Func<string, string?> environment)
    {
        List<string> errors = [];
        List<IDisposable> disposables = [];
        bool production = config.IsProduction;
        try
        {
            foreach ((string name, MetadataStoreConfiguration store) in config.MetadataStores)
            {
                ValidateMetadataStore(name, store, production, errors);
            }

            foreach ((string name, BackendConfiguration backend) in config.Backends)
            {
                BackendFactory.Validate(name, backend, production, environment, errors);
            }

            HashSet<NamespaceId> known = [];
            foreach ((string id, NamespaceConfiguration ns) in config.Namespaces)
            {
                if (TryReadNamespace(id, ns, config, errors, out NamespaceId nsId, out _))
                {
                    known.Add(nsId);
                }
            }

            List<string> warnings = [];
            if (config.Kmip.Enabled)
            {
                BuildKmip(config.Kmip, known, environment, errors, warnings, disposables);
            }

            if (config.Vault.Enabled)
            {
                BuildVault(config.Vault, known, production, environment, errors, warnings, disposables);
            }

            if (config.RateLimit.PermitsPerSecond < 0 || (config.RateLimit.PermitsPerSecond > 0 && config.RateLimit.Burst < config.RateLimit.PermitsPerSecond))
            {
                errors.Add(ServerMessages.ConfigInvalidRateLimit.Filled(nameof(config.RateLimit), nameof(config.RateLimit.PermitsPerSecond), nameof(config.RateLimit.Burst)));
            }

            if (config.Cache.PlaintextTtl < TimeSpan.Zero || config.Cache.PlaintextTtl > KeysGateway.Core.Storage.PlaintextCache.MaxTtl)
            {
                errors.Add(ServerMessages.ConfigInvalidPlaintextTtl.Filled(nameof(config.Cache), nameof(config.Cache.PlaintextTtl)));
            }

            if (config.Cache.TransitKeyTtl < TimeSpan.Zero || config.Cache.TransitKeyTtl > TransitKeyCache.MaxTtl)
            {
                errors.Add(ServerMessages.ConfigInvalidTransitKeyTtl.Filled(nameof(config.Cache), nameof(config.Cache.TransitKeyTtl)));
            }

            if (config.Cache.TransitKeyCapacity < 0 || config.Cache.TransitKeyCapacity > TransitKeyCache.MaxCapacity)
            {
                errors.Add(ServerMessages.ConfigInvalidTransitKeyCapacity.Filled(nameof(config.Cache), nameof(config.Cache.TransitKeyCapacity)));
            }

            if (config.ReconcileInterval < TimeSpan.FromSeconds(10) || config.ReconcileInterval > TimeSpan.FromDays(1))
            {
                errors.Add(ServerMessages.ConfigInvalidReconcileInterval.Filled(nameof(config.ReconcileInterval)));
            }

            if (config.Health.Interval < TimeSpan.FromSeconds(5) || config.Health.Interval > TimeSpan.FromHours(1))
            {
                errors.Add(ServerMessages.ConfigInvalidHealthInterval.Filled(nameof(config.Health), nameof(config.Health.Interval)));
            }

            if (!string.IsNullOrEmpty(config.Health.Url))
            {
                if (!Uri.TryCreate(config.Health.Url, UriKind.Absolute, out Uri? healthUrl) || healthUrl.Scheme != Uri.UriSchemeHttp || EndpointAddress.Parse(healthUrl.Host) is null)
                {
                    errors.Add(ServerMessages.ConfigInvalidHealthUrl.Filled(nameof(config.Health), nameof(config.Health.Url)));
                }
                else if (healthUrl.Port == 0)
                {
                    // A dynamic port cannot be told apart from the Vault listener, which would then serve the Vault API
                    // over plain HTTP.
                    errors.Add(ServerMessages.ConfigPortRequired.Filled(nameof(config.Health), nameof(config.Health.Url)));
                }
                else if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? vaultUrl) && vaultUrl.Port == healthUrl.Port)
                {
                    errors.Add(ServerMessages.ConfigHealthPortConflict.Filled(nameof(config.Health), nameof(config.Health.Url)));
                }
            }

            if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? listen) && EndpointAddress.Parse(listen.Host) is null)
            {
                errors.Add(ServerMessages.ConfigInvalidVaultHost.Filled(nameof(config.Vault), nameof(config.Vault.Url)));
            }

            if (config.Vault.MaxConnections is < 1 or > 100000)
            {
                errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(nameof(config.Vault), nameof(config.Vault.MaxConnections)), 1, 100000, config.Vault.MaxConnections));
            }

            if (config.Vault.MaxConnectionsPerAddress is < 1 or > 100000)
            {
                errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(nameof(config.Vault), nameof(config.Vault.MaxConnectionsPerAddress)), 1, 100000, config.Vault.MaxConnectionsPerAddress));
            }

            if (config.Vault.MaxConcurrentRequestsPerToken is < 1 or > 10000)
            {
                errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(nameof(config.Vault), nameof(config.Vault.MaxConcurrentRequestsPerToken)), 1, 10000, config.Vault.MaxConcurrentRequestsPerToken));
            }

            // Only the SQLite material stores that are valid so far are backed up.
            HashSet<string> backupDirectories = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach ((string name, BackendConfiguration backend) in config.Backends)
            {
                MaterialStoreConfiguration store = backend.Store;
                if (store.Type == "SqliteMaterial" && store.AcknowledgeSingleCopy && !string.IsNullOrWhiteSpace(store.Path) && !string.IsNullOrWhiteSpace(store.BackupDirectory)
                    && !backupDirectories.Add(Path.GetFullPath(store.BackupDirectory)))
                {
                    errors.Add(ServerMessages.ConfigSharedBackupDirectory.Filled(Setting("Backends", name), nameof(MaterialStoreConfiguration.BackupDirectory)));
                }
            }
        }
        finally
        {
            foreach (IDisposable d in disposables)
            {
                d.Dispose();
            }
        }

        return errors;
    }

    public static async Task<GatewayRuntime> BuildAsync(
        GatewayConfiguration config, Func<string, string?> environment, CancellationToken ct, bool checkHealth = true, ILoggerFactory? loggers = null)
    {
        loggers ??= Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance;
        ILogger logger = loggers.CreateLogger(typeof(GatewayComposer).FullName!);
        long started = Stopwatch.GetTimestamp();
        EffectiveConfigurationLog.Write(config, logger);
        IReadOnlyList<string> invalid = Validate(config, environment);
        if (invalid.Count > 0)
        {
            logger.LogComposerInvalid(Stopwatch.GetElapsedTime(started).TotalMilliseconds, invalid.Count);
            throw new GatewayConfigurationException(invalid);
        }

        List<string> errors = [];
        HashSet<string> retryable = new(StringComparer.Ordinal); // problems that a later start may not meet
        List<IDisposable> disposables = [];
        bool production = config.IsProduction;

        Dictionary<string, IMetadataStore> metadataStores = new(StringComparer.Ordinal);
        List<(string Setting, string Path)> created = [];
        foreach ((string name, MetadataStoreConfiguration store) in config.MetadataStores)
        {
            if (store.Type == "InMemory")
            {
                metadataStores[name] = new InMemoryMetadataStore { Logger = loggers.CreateLogger<InMemoryMetadataStore>() };
                continue;
            }

            try // Sqlite: Validate refused the other types and a missing path
            {
                if (!File.Exists(Path.GetFullPath(store.Path!)))
                {
                    created.Add((Setting("MetadataStores", name), store.Path!));
                    logger.LogComposerNewDatabase(Setting("MetadataStores", name), store.Path!);
                }

                SqliteMetadataStore sqlite = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = store.Path!, Logger = loggers.CreateLogger<SqliteMetadataStore>() }, ct).ConfigureAwait(false);
                disposables.Add(sqlite);
                metadataStores[name] = sqlite;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidOperationException or UnauthorizedAccessException)
            {
                errors.Add(ServerMessages.ConfigCannotOpenSqlite.Filled(Setting("MetadataStores", name), ex.Message));
            }
            catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or StorageUnavailableException)
            {
                // Not a database, a corrupt file, a read-only volume: a configuration error, not a crash. A busy or
                // locked database, or an I/O error, may be gone at the next start.
                AddStoreOpenProblem(Setting("MetadataStores", name), ex, errors, retryable);
            }
        }

        Dictionary<string, (IMaterialStore Store, IKeyProtector Protector)> backends = new(StringComparer.Ordinal);
        List<SqliteMaterialBackup> backups = [];
        foreach ((string name, BackendConfiguration backend) in config.Backends)
        {
            if (backend.Store.Type == "SqliteMaterial" && !string.IsNullOrWhiteSpace(backend.Store.Path) && !File.Exists(Path.GetFullPath(backend.Store.Path)))
            {
                created.Add((Setting("Backends", name), backend.Store.Path));
                logger.LogComposerNewDatabase(Setting("Backends", name), backend.Store.Path);
            }

            (IMaterialStore? store, IKeyProtector? protector) = await BackendFactory.BuildAsync(name, backend, production, environment, errors, disposables, backups, loggers, retryable, ct).ConfigureAwait(false);
            if (store is not null && protector is not null)
            {
                backends[name] = (store, protector);
                logger.LogComposerBackendBuilt(name, store.GetType().Name, protector.GetType().Name, protector.Capabilities.ProviderName, protector.Capabilities.IsProductionGrade ? "true" : "false");
            }
        }

        List<GatewayNamespace> namespaces = [];
        foreach ((string id, NamespaceConfiguration ns) in config.Namespaces)
        {
            // Validate accepted the namespace; a backend or store that failed to open has been reported.
            if (TryReadNamespace(id, ns, config, errors, out NamespaceId nsId, out NamespaceOptions? options)
                && backends.TryGetValue(ns.Backend, out (IMaterialStore Store, IKeyProtector Protector) backend)
                && metadataStores.TryGetValue(ns.MetadataStore, out IMetadataStore? meta))
            {
                namespaces.Add(new GatewayNamespace(nsId, meta, backend.Store, backend.Protector, options!));
            }
        }

        HashSet<NamespaceId> known = [.. namespaces.Select(n => n.Id)];
        List<string> warnings = [];
        foreach ((string name, BackendConfiguration backend) in config.Backends)
        {
            BackendFactory.CheckAzureCertificateFile(name, backend, errors, warnings);
        }

        KmipServerOptions? kmip = config.Kmip.Enabled ? BuildKmip(config.Kmip, known, environment, errors, warnings, disposables) : null;
        (VaultApiOptions? vault, X509Certificate2? vaultCert) = config.Vault.Enabled ? BuildVault(config.Vault, known, production, environment, errors, warnings, disposables) : (null, null);

        // The limits were validated.
        KeysGateway.Core.Diagnostics.PrincipalRateLimiter? rateLimiter = null;
        if (config.RateLimit.PermitsPerSecond > 0)
        {
            rateLimiter = new KeysGateway.Core.Diagnostics.PrincipalRateLimiter(config.RateLimit.PermitsPerSecond, config.RateLimit.Burst)
            {
                Logger = loggers.CreateLogger<KeysGateway.Core.Diagnostics.PrincipalRateLimiter>(),
            };
            disposables.Add(rateLimiter);
        }

        KeysGateway.Core.Storage.PlaintextCache? plaintextCache = null;
        if (config.Cache.PlaintextTtl > TimeSpan.Zero)
        {
            plaintextCache = new KeysGateway.Core.Storage.PlaintextCache(config.Cache.PlaintextTtl, TimeProvider.System)
            {
                Logger = loggers.CreateLogger<KeysGateway.Core.Storage.PlaintextCache>(),
            };
            disposables.Add(plaintextCache);
        }

        TransitKeyCache? transitKeyCache = null;
        if (config.Cache.TransitKeyTtl > TimeSpan.Zero && config.Cache.TransitKeyCapacity > 0)
        {
            transitKeyCache = new TransitKeyCache(config.Cache.TransitKeyTtl, TimeProvider.System, config.Cache.TransitKeyCapacity)
            {
                Logger = loggers.CreateLogger<TransitKeyCache>(),
            };
            disposables.Add(transitKeyCache);
        }

        if (production)
        {
            // A new, empty database in Production usually means a volume that is not mounted or a mistyped path.
            warnings.AddRange(created.Select(c => ServerMessages.WarningNewSqliteDatabase.Filled(c.Setting, c.Path)));
        }
        else
        {
            // Development mode allows plain HTTP, in-memory stores and unsafe keys without a word: say so.
            warnings.Add(ServerMessages.WarningDevelopmentMode.Filled(nameof(config.Mode)));
        }

        if (plaintextCache is not null)
        {
            warnings.Add(ServerMessages.WarningPlaintextCache.Filled(config.Cache.PlaintextTtl.ToString("c", System.Globalization.CultureInfo.InvariantCulture)));
        }

        if (errors.Count == 0 && checkHealth)
        {
            // KEK safety and reachability: an unsafe key or vault refuses Production start-up.
            IEnumerable<object> components = backends.Values.SelectMany(b => new object[] { b.Store, b.Protector }).Distinct();
            foreach (IBackendHealthCheck check in components.OfType<IBackendHealthCheck>())
            {
                using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(20));
                long checkStarted = Stopwatch.GetTimestamp();
                BackendHealth health;
                try
                {
                    health = await check.CheckHealthAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    health = new BackendHealth(BackendHealthStatus.Degraded, check.GetType().Name, [ServerMessages.HealthCheckTimedOut.CurrentValue]);
                }
#pragma warning disable CA1031 // A backend's unexpected exception is a failed check, reported by type only.
                catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
                {
                    health = new BackendHealth(BackendHealthStatus.Degraded, check.GetType().Name, [ServerMessages.HealthCheckFailed.Filled(ex.GetType().Name)]);
                }

                string problems = string.Join("; ", health.Problems);
                logger.LogComposerHealthCheck(health.Component, health.Status.ToString(), Stopwatch.GetElapsedTime(checkStarted).TotalMilliseconds);
                if (problems.Length > 0)
                {
                    logger.LogComposerHealthProblems(health.Component, problems);
                }

                switch (health.Status)
                {
                    case BackendHealthStatus.Unsafe when production:
                        errors.Add(ServerMessages.BackendUnsafeRefused.Filled(health.Component, problems));
                        break;
                    case BackendHealthStatus.Unsafe:
                        warnings.Add(ServerMessages.BackendUnsafeAllowed.Filled(health.Component, problems));
                        break;
                    case BackendHealthStatus.Degraded:
                        warnings.Add(ServerMessages.BackendUnreachable.Filled(health.Component, problems));
                        break;
                    default:
                        break;
                }
            }
        }

        if (errors.Count > 0)
        {
            foreach (IDisposable d in disposables)
            {
                d.Dispose();
            }

            logger.LogComposerRejected(Stopwatch.GetElapsedTime(started).TotalMilliseconds, errors.Count);
            throw new GatewayConfigurationException(errors, retryable: errors.TrueForAll(retryable.Contains));
        }

        logger.LogComposerBuilt(Stopwatch.GetElapsedTime(started).TotalMilliseconds, namespaces.Count, backups.Count, warnings.Count);
        Dictionary<string, IMaterialStore> materialStores = backends.ToDictionary(b => b.Key, b => b.Value.Store, StringComparer.Ordinal);
        return new GatewayRuntime(new NamespaceRegistry(namespaces), kmip, vault, vaultCert, disposables, warnings, backups, metadataStores, materialStores, rateLimiter, plaintextCache, transitKeyCache);
    }

    /// <summary>
    /// Builds the settings that can change without a restart: KMIP certificate, client CAs and client rules; Vault
    /// certificate and tokens. The reloadable settings are validated as at start-up; on any error there nothing is
    /// returned. Settings that need a restart (ports, addresses, limits, the Vault URL, mounts) do not block a reload:
    /// their problems are returned in <see cref="ReloadableSettings.RestartProblems"/>. A client rule or token for a
    /// namespace that the same edit adds (it runs only after a restart) is left out and returned in
    /// <see cref="ReloadableSettings.Deferred"/>, so that the removal of a compromised token or rule in that edit still
    /// takes effect at once.
    /// </summary>
    /// <param name="config">The new configuration.</param>
    /// <param name="known">The running namespaces (namespaces themselves need a restart).</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="logger">The logger for the build outcome, or <see langword="null"/> for none.</param>
    /// <returns>The new settings; the caller owns the disposables.</returns>
    /// <exception cref="GatewayConfigurationException">The configuration is invalid.</exception>
    public static ReloadableSettings BuildReloadable(GatewayConfiguration config, IReadOnlyCollection<NamespaceId> known, Func<string, string?> environment, ILogger? logger = null)
    {
        List<string> errors = [];
        List<IDisposable> disposables = [];
        HashSet<NamespaceId> namespaces = [.. known];
        ReloadScope reload = new();
        foreach (string id in config.Namespaces.Keys)
        {
            if (NamespaceId.TryParse(id, out NamespaceId configured) && !namespaces.Contains(configured))
            {
                reload.Pending.Add(configured);
            }
        }

        List<string> warnings = []; // the pepper warnings are reported at start-up only
        KmipServerOptions? kmip = config.Kmip.Enabled ? BuildKmip(config.Kmip, namespaces, environment, errors, warnings, disposables, reload) : null;
        (VaultApiOptions? vault, X509Certificate2? vaultCert) = config.Vault.Enabled ? BuildVault(config.Vault, namespaces, config.IsProduction, environment, errors, warnings, disposables, reload) : (null, null);
        logger?.LogComposerReloadableBuilt(kmip?.ClientRules.Count ?? 0, vault?.Tokens.Count ?? 0, errors.Count);
        if (errors.Count > 0)
        {
            foreach (IDisposable d in disposables)
            {
                d.Dispose();
            }

            throw new GatewayConfigurationException(errors);
        }

        return new ReloadableSettings(kmip, vault is null ? null : [.. vault.Tokens], vaultCert, disposables, reload.Deferred, reload.RestartProblems);
    }

    /// <summary>
    /// A fingerprint of every setting that needs a restart (stores, backends, namespaces, mounts, endpoints, limits):
    /// the configuration with the reloadable settings left out.
    /// </summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The fingerprint.</returns>
    public static string RestartFingerprint(GatewayConfiguration config)
    {
        JsonObject node = JsonSerializer.SerializeToNode(config)!.AsObject();
        foreach (string reloadable in (string[])["CertificatePath", "CertificateKeyPath", "TrustedClientCaPaths", "RevocationMode", "ClientRules", "CredentialPepperEnvironmentVariable", "CredentialPepperFile"])
        {
            node["Kmip"]?.AsObject().Remove(reloadable);
        }

        foreach (string reloadable in (string[])["CertificatePath", "CertificateKeyPath", "Tokens"])
        {
            node["Vault"]?.AsObject().Remove(reloadable);
        }

        node.Remove(nameof(GatewayConfiguration.License)); // the licence monitor follows every change
        return node.ToJsonString();
    }

    /// <summary>Joins the parts of a configuration path (<c>Namespaces:pg-a:RootKeyCheck</c>) for a message.</summary>
    /// <param name="parts">The section names, entry names and option names.</param>
    /// <returns>The path.</returns>
    internal static string Setting(params string[] parts) => string.Join(':', parts);

    /// <summary>Reports a missing directory: the gateway never creates the directory of a database file.</summary>
    /// <param name="setting">The configuration path of the setting that names the file.</param>
    /// <param name="path">The file path (already resolved against the content root).</param>
    /// <param name="errors">Receives the problem.</param>
    internal static void CheckParentDirectory(string setting, string path, List<string> errors)
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
        {
            errors.Add(ServerMessages.ConfigDirectoryMissing.Filled(setting, directory));
        }
    }

    private static void ValidateMetadataStore(string name, MetadataStoreConfiguration store, bool production, List<string> errors)
    {
        switch (store.Type)
        {
            case "InMemory":
                if (production)
                {
                    errors.Add(ServerMessages.ConfigInMemoryMetadataStore.Filled(Setting("MetadataStores", name)));
                }

                break;
            case "Sqlite":
                if (string.IsNullOrWhiteSpace(store.Path))
                {
                    errors.Add(ServerMessages.ConfigOptionRequired.Filled(Setting("MetadataStores", name), nameof(store.Path)));
                }
                else
                {
                    CheckParentDirectory(Setting("MetadataStores", name, nameof(store.Path)), store.Path, errors);
                }

                break;
            default:
                errors.Add(ServerMessages.ConfigUnknownType.Filled(Setting("MetadataStores", name), store.Type));
                break;
        }
    }

    // A namespace refers to a backend and a metadata store that exist in the configuration; its options are valid.
    private static bool TryReadNamespace(string id, NamespaceConfiguration ns, GatewayConfiguration config, List<string> errors, out NamespaceId nsId, out NamespaceOptions? options)
    {
        options = null;
        if (!NamespaceId.TryParse(id, out nsId))
        {
            errors.Add(ServerMessages.ConfigInvalidNamespaceId.Filled(Setting("Namespaces", id)));
            return false;
        }

        if (!config.Backends.ContainsKey(ns.Backend))
        {
            errors.Add(ServerMessages.ConfigUnknownBackend.Filled(Setting("Namespaces", id), ns.Backend));
            return false;
        }

        if (!config.MetadataStores.ContainsKey(ns.MetadataStore))
        {
            errors.Add(ServerMessages.ConfigUnknownMetadataStore.Filled(Setting("Namespaces", id), ns.MetadataStore));
            return false;
        }

        DestroyPolicy? policy = ParseDestroyPolicy(ns.DestroyPolicy, Setting("Namespaces", id, nameof(ns.DestroyPolicy)), errors);
        if (policy is null)
        {
            return false;
        }

        string? rootKeyCheck = string.IsNullOrWhiteSpace(ns.RootKeyCheck) ? null : ns.RootKeyCheck.Trim();
        if (rootKeyCheck is not null
            && (rootKeyCheck.Length != KeysGateway.Core.Protection.NamespaceKeys.CheckValueLength || !rootKeyCheck.All(c => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c))))
        {
            errors.Add(ServerMessages.ConfigInvalidRootKeyCheck.Filled(Setting("Namespaces", id, nameof(ns.RootKeyCheck)), KeysGateway.Core.Protection.NamespaceKeys.CheckValueLength, CommandLines.AdminCheck));
            return false;
        }

        options = new NamespaceOptions
        {
            AllowDestroy = ns.AllowDestroy,
            DestroyPolicy = policy,
            AllowGetWhenDeactivated = ns.AllowGetWhenDeactivated,
            RootKeyCheck = rootKeyCheck,
        };
        return true;
    }

    private static DestroyPolicy? ParseDestroyPolicy(DestroyPolicyConfiguration c, string where, List<string> errors)
    {
        if (c.Days < 0 || c.Days > 3650 || c.BackendRecoveryDays < 0 || c.BackendRecoveryDays > 90)
        {
            errors.Add(ServerMessages.ConfigInvalidDestroyPolicyDays.Filled(where, nameof(c.Days), nameof(c.BackendRecoveryDays)));
            return null;
        }

        switch (c.Mode)
        {
            case "Grace":
                return new DestroyPolicy(DestroyMode.Grace, c.Days, c.BackendRecoveryDays);
            case "Immediate":
                return new DestroyPolicy(DestroyMode.Immediate, 0, c.BackendRecoveryDays);
            case "Purge":
                return DestroyPolicy.Purge;
            default:
                errors.Add(ServerMessages.ConfigUnknownDestroyMode.Filled(where, nameof(c.Mode), c.Mode));
                return null;
        }
    }

    private static GatewayPermissions ParsePermissions(List<string> names, string where, List<string> errors)
    {
        if (names.Count == 0)
        {
            return GatewayPermissions.DatabaseClient;
        }

        GatewayPermissions result = GatewayPermissions.None;
        foreach (string name in names)
        {
            if (TryParseName(name, out GatewayPermissions p))
            {
                result |= p;
            }
            else
            {
                errors.Add(ServerMessages.ConfigUnknownPermission.Filled(where, name));
            }
        }

        return result;
    }

    // An enumeration value given by one of its names only: Enum.TryParse also accepts numbers ("255" would grant every
    // permission), undefined values and comma-separated lists.
    private static bool TryParseName<TEnum>(string? text, out TEnum value)
        where TEnum : struct, Enum
    {
        value = default;
        return !string.IsNullOrEmpty(text)
            && char.IsAsciiLetter(text[0])
            && text.All(char.IsAsciiLetterOrDigit)
            && Enum.TryParse(text, ignoreCase: false, out value)
            && Enum.IsDefined(value);
    }

    // Reports names that are empty or used more than once in one list (tokens, client rules, mounts).
    private static void CheckUniqueNames(IEnumerable<string?> names, string where, List<string> errors)
    {
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (string? name in names)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                errors.Add(ServerMessages.ConfigEmptyName.Filled(where));
            }
            else if (!seen.Add(name))
            {
                errors.Add(ServerMessages.ConfigDuplicateName.Filled(where, name));
            }
        }
    }

    private static X509Certificate2? LoadCertificate(string? certPath, string? keyPath, string where, List<string> errors, List<string> warnings, List<IDisposable> disposables)
    {
        if (string.IsNullOrWhiteSpace(certPath) || string.IsNullOrWhiteSpace(keyPath))
        {
            errors.Add(ServerMessages.ConfigTwoOptionsRequired.Filled(where, nameof(KmipConfiguration.CertificatePath), nameof(KmipConfiguration.CertificateKeyPath)));
            return null;
        }

        // Bounded reads of regular files only, and a warning for a key file others can read.
        X509Certificate2? cert = SecretFiles.LoadCertificateWithKey(certPath, keyPath, out string? problem, out string? exposed);
        if (exposed is not null)
        {
            warnings.Add(ServerMessages.ConfigProblem.Filled(Setting(where, nameof(KmipConfiguration.CertificateKeyPath)), exposed));
        }

        if (cert is null)
        {
            errors.Add(ServerMessages.ConfigCannotLoadCertificate.Filled(where, problem ?? string.Empty));
            return null;
        }

        disposables.Add(cert);
        return cert;
    }

    // The pepper file wins over the environment variable; a problem with the file is added to the errors (the variable is
    // then not tried), and a variable that is set as well is reported as a warning.
    private static string? ReadPepper(string setting, string? file, string variable, Func<string, string?> environment, List<string> errors, List<string> warnings)
    {
        if (string.IsNullOrEmpty(file))
        {
            return environment(variable);
        }

        if (!string.IsNullOrEmpty(environment(variable)))
        {
            warnings.Add(ServerMessages.ConfigPepperFileAndVariable.Filled(setting, file, variable));
        }

        string? secret = SecretFiles.ReadSecret(file, out string? problem, out string? exposed);
        if (problem is not null)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(setting, problem));
        }

        if (exposed is not null)
        {
            warnings.Add(ServerMessages.ConfigProblem.Filled(setting, exposed));
        }

        return secret;
    }

    private static KmipServerOptions BuildKmip(
        KmipConfiguration kmip, HashSet<NamespaceId> known, Func<string, string?> environment, List<string> errors, List<string> warnings, List<IDisposable> disposables, ReloadScope? reload = null)
    {
        KmipServerOptions options = new() { Port = kmip.Port, MaxConnections = kmip.MaxConnections };
        List<string> restartErrors = reload?.RestartProblems ?? errors;
        if (kmip.Port is < 1 or > 65535)
        {
            restartErrors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.Port)), 1, 65535, kmip.Port));
        }

        if (kmip.MaxConnections is < 1 or > 100000)
        {
            restartErrors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.MaxConnections)), 1, 100000, kmip.MaxConnections));
        }

        if (kmip.IdleTimeoutSeconds is < 0 or > MaxIdleTimeoutSeconds)
        {
            restartErrors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.IdleTimeoutSeconds)), 0, MaxIdleTimeoutSeconds, kmip.IdleTimeoutSeconds));
        }
        else
        {
            options.IdleTimeout = kmip.IdleTimeoutSeconds == 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(kmip.IdleTimeoutSeconds);
        }

        if (TryParseName(kmip.RevocationMode, out X509RevocationMode revocation))
        {
            options.RevocationMode = revocation;
        }
        else
        {
            errors.Add(ServerMessages.ConfigInvalidRevocationMode.Filled(Kmip, nameof(kmip.RevocationMode), kmip.RevocationMode));
        }

        if (!IPAddress.TryParse(kmip.Address, out IPAddress? address))
        {
            restartErrors.Add(ServerMessages.ConfigInvalidAddress.Filled(Setting(Kmip, nameof(kmip.Address)), kmip.Address));
        }
        else
        {
            options.Address = address;
        }

        options.ServerCertificate = LoadCertificate(kmip.CertificatePath, kmip.CertificateKeyPath, Kmip, errors, warnings, disposables);
        foreach (string caPath in kmip.TrustedClientCaPaths)
        {
            // ArgumentException (an empty or malformed path in the list) is reported as a problem too.
            X509Certificate2Collection cas = [];
            if (SecretFiles.TryImportCertificates(caPath, cas, out string? caProblem))
            {
                options.TrustedClientRoots.AddRange(cas);
            }
            else
            {
                errors.Add(ServerMessages.ConfigCannotLoadCa.Filled(Setting(Kmip, nameof(kmip.TrustedClientCaPaths)), caPath, caProblem ?? string.Empty));
            }
        }

        if (options.TrustedClientRoots.Count == 0)
        {
            errors.Add(ServerMessages.ConfigNoClientCa.Filled(Setting(Kmip, nameof(kmip.TrustedClientCaPaths))));
        }

        CheckUniqueNames(kmip.ClientRules.Select(r => r.Name), Setting(Kmip, nameof(kmip.ClientRules)), errors);
        foreach (ClientRuleConfiguration rule in kmip.ClientRules)
        {
            if (!NamespaceId.TryParse(rule.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                if (reload is not null && NamespaceId.TryParse(rule.Namespace, out _) && reload.Pending.Contains(ns))
                {
                    reload.Deferred.Add((Setting(Kmip, nameof(kmip.ClientRules), rule.Name), rule.Namespace));
                }
                else
                {
                    errors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Kmip, nameof(kmip.ClientRules), rule.Name), rule.Namespace));
                }

                continue;
            }

            options.ClientRules.Add(new KmipClientRule
            {
                Name = rule.Name,
                Namespace = ns,
                Permissions = ParsePermissions(rule.Permissions, Setting(Kmip, nameof(kmip.ClientRules), rule.Name), errors),
                SubjectCommonName = rule.SubjectCommonName,
                SanDns = rule.SanDns,
                SanUri = rule.SanUri,
                SanEmail = rule.SanEmail,
                Issuer = rule.Issuer,
                CertificateSha256 = rule.CertificateSha256,
                SpkiSha256 = rule.SpkiSha256,
                CredentialUsername = rule.CredentialUsername,
                CredentialPasswordHash = rule.CredentialPasswordHash,
            });
        }

        if (kmip.ClientRules.Any(r => r.CredentialUsername is not null || r.CredentialPasswordHash is not null))
        {
            string? pepper = ReadPepper(Setting(Kmip, nameof(kmip.CredentialPepperFile)), kmip.CredentialPepperFile, kmip.CredentialPepperEnvironmentVariable, environment, errors, warnings);
            try
            {
                options.CredentialPepper = string.IsNullOrEmpty(pepper) ? [] : Convert.FromBase64String(pepper);
            }
            catch (FormatException)
            {
                options.CredentialPepper = [];
            }

            if (options.CredentialPepper.Length < 32)
            {
                if (string.IsNullOrEmpty(kmip.CredentialPepperFile))
                {
                    errors.Add(ServerMessages.ConfigCredentialPepperMissing.Filled(Kmip, 32, kmip.CredentialPepperEnvironmentVariable));
                }
                else if (pepper is not null)
                {
                    // A file that could not be read has been reported already.
                    errors.Add(ServerMessages.ConfigCredentialPepperFileInvalid.Filled(Kmip, 32, kmip.CredentialPepperFile));
                }
            }
        }

        try
        {
            _ = new ClientCertificateAuthenticator(options);
        }
        catch (ArgumentException ex)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(Setting(Kmip, nameof(kmip.ClientRules)), ex.Message));
        }

        return options;
    }

    private static (VaultApiOptions? Options, X509Certificate2? Certificate) BuildVault(
        VaultConfiguration vault, HashSet<NamespaceId> known, bool production, Func<string, string?> environment, List<string> errors, List<string> warnings, List<IDisposable> disposables, ReloadScope? reload = null)
    {
        VaultApiOptions options = new() { MaxConcurrentRequestsPerToken = vault.MaxConcurrentRequestsPerToken };
        X509Certificate2? cert = null;
        List<string> restartErrors = reload?.RestartProblems ?? errors;
        if (!Uri.TryCreate(vault.Url, UriKind.Absolute, out Uri? url) || url.Scheme is not ("https" or "http"))
        {
            restartErrors.Add(ServerMessages.ConfigInvalidVaultUrl.Filled(Setting(Vault, nameof(vault.Url)), vault.Url));
        }
        else if (url.Scheme == "http")
        {
            if (production)
            {
                restartErrors.Add(ServerMessages.ConfigPlainHttpRefused.Filled(Setting(Vault, nameof(vault.Url))));
            }
        }
        else
        {
            cert = LoadCertificate(vault.CertificatePath, vault.CertificateKeyPath, Vault, errors, warnings, disposables);
        }

        string? pepper = ReadPepper(Setting(Vault, nameof(vault.TokenPepperFile)), vault.TokenPepperFile, vault.TokenPepperEnvironmentVariable, environment, errors, warnings);
        if (string.IsNullOrEmpty(pepper))
        {
            // A file that could not be read has been reported already.
            if (string.IsNullOrEmpty(vault.TokenPepperFile))
            {
                errors.Add(ServerMessages.ConfigTokenPepperNotSet.Filled(Vault, vault.TokenPepperEnvironmentVariable));
            }
        }
        else
        {
            try
            {
                options.TokenPepper = Convert.FromBase64String(pepper);
                if (options.TokenPepper.Length < 32)
                {
                    errors.Add(string.IsNullOrEmpty(vault.TokenPepperFile)
                        ? ServerMessages.ConfigTokenPepperTooShort.Filled(Vault, 32)
                        : ServerMessages.ConfigTokenPepperFileTooShort.Filled(Vault, vault.TokenPepperFile, 32));
                }
            }
            catch (FormatException)
            {
                errors.Add(string.IsNullOrEmpty(vault.TokenPepperFile)
                    ? ServerMessages.ConfigTokenPepperNotBase64.Filled(Vault)
                    : ServerMessages.ConfigTokenPepperFileNotBase64.Filled(Vault, vault.TokenPepperFile));
            }
        }

        // Mounts need a restart: on a reload their problems do not block the tokens.
        CheckUniqueNames(vault.Mounts.Select(m => m.Path.Trim('/')), Setting(Vault, nameof(vault.Mounts)), restartErrors);
        foreach (MountConfiguration m in vault.Mounts)
        {
            string path = m.Path.Trim('/');
            if (path.Length == 0 || path.StartsWith("sys", StringComparison.Ordinal) || path.StartsWith("auth", StringComparison.Ordinal)
                || path.Split('/').Any(s => s.Length == 0 || s is "." or ".."))
            {
                restartErrors.Add(ServerMessages.ConfigInvalidMountPath.Filled(Setting(Vault, nameof(vault.Mounts), m.Path)));
                continue;
            }

            if (!NamespaceId.TryParse(m.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                // A mount for a namespace that the same edit adds is valid; it is served after the restart.
                if (reload is null || !NamespaceId.TryParse(m.Namespace, out _) || !reload.Pending.Contains(ns))
                {
                    restartErrors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Vault, nameof(vault.Mounts), m.Path), m.Namespace));
                }

                continue;
            }

            string mountSetting = Setting(Vault, nameof(vault.Mounts), m.Path);
            bool transit = string.Equals(m.Type, MountConfiguration.TransitType, StringComparison.Ordinal);
            if (!transit && !string.Equals(m.Type, MountConfiguration.KvType, StringComparison.Ordinal))
            {
                restartErrors.Add(ServerMessages.ConfigUnknownMountType.Filled(Setting(mountSetting, nameof(m.Type)), m.Type));
                continue;
            }

            if (transit)
            {
                // The settings of a KV mount have no meaning for a Transit mount; refuse them rather than ignore them.
                (bool IsSet, string Option)[] kvOnly =
                [
                    (m.WritePolicy is not null, nameof(m.WritePolicy)),
                    (m.MaxVersions != 0, nameof(m.MaxVersions)),
                    (m.CasRequired, nameof(m.CasRequired)),
                ];
                bool refused = false;
                foreach ((bool isSet, string option) in kvOnly)
                {
                    if (isSet)
                    {
                        restartErrors.Add(ServerMessages.ConfigTransitMountSetting.Filled(Setting(mountSetting, option), option));
                        refused = true;
                    }
                }

                if (!refused)
                {
                    options.TransitMounts.Add(new TransitMount(path, ns) { Description = m.Description });
                }

                continue;
            }

            string writePolicy = m.WritePolicy ?? MountConfiguration.DefaultWritePolicy;
            if (!TryParseName(writePolicy, out KvWritePolicy policy) || policy == KvWritePolicy.None)
            {
                restartErrors.Add(ServerMessages.ConfigUnknownWritePolicy.Filled(mountSetting, writePolicy));
                continue;
            }

            options.Mounts.Add(new KvMount(path, ns, policy) { MaxVersions = m.MaxVersions, CasRequired = m.CasRequired, Description = m.Description });
        }

        // A mount inside another ("a" and "a/data") would take some of the other's paths, depending on which matches first.
        foreach (MountConfiguration inner in vault.Mounts)
        {
            string innerPath = inner.Path.Trim('/');
            MountConfiguration? outer = vault.Mounts.FirstOrDefault(o => o.Path.Trim('/') is { Length: > 0 } outerPath && innerPath.StartsWith(outerPath + "/", StringComparison.Ordinal));
            if (outer is not null)
            {
                restartErrors.Add(ServerMessages.ConfigMountShadowed.Filled(Setting(Vault, nameof(vault.Mounts), inner.Path), outer.Path.Trim('/')));
            }
        }

        CheckUniqueNames(vault.Tokens.Select(t => t.Name), Setting(Vault, nameof(vault.Tokens)), errors);
        HashSet<string> hashes = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> mountPaths = new(vault.Mounts.Select(m => m.Path.Trim('/')), StringComparer.Ordinal);
        Dictionary<string, string> mountNamespaces = new(StringComparer.Ordinal);
        foreach (MountConfiguration m in vault.Mounts)
        {
            mountNamespaces.TryAdd(m.Path.Trim('/'), m.Namespace);
        }

        foreach (TokenConfiguration t in vault.Tokens)
        {
            if (!NamespaceId.TryParse(t.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                if (reload is not null && NamespaceId.TryParse(t.Namespace, out _) && reload.Pending.Contains(ns))
                {
                    reload.Deferred.Add((Setting(Vault, nameof(vault.Tokens), t.Name), t.Namespace));
                }
                else
                {
                    errors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), t.Namespace));
                }

                continue;
            }

            if (t.TokenHash.Length != 64 || !t.TokenHash.All(char.IsAsciiHexDigit))
            {
                errors.Add(ServerMessages.ConfigInvalidTokenHash.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), nameof(t.TokenHash), CommandLines.TokenCreate));
                continue;
            }

            if (!hashes.Add(t.TokenHash))
            {
                // Two entries for one token: the first would always win, and they would share audit and rate limit.
                errors.Add(ServerMessages.ConfigDuplicateTokenHash.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), nameof(t.TokenHash)));
                continue;
            }

            foreach (string mount in t.Mounts.Where(mount => !mountPaths.Contains(mount.Trim('/'))))
            {
                errors.Add(ServerMessages.ConfigUnknownTokenMount.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), mount));
            }

            // A token serves one namespace; a mount of another namespace would never be usable with it.
            foreach (string mount in t.Mounts)
            {
                if (mountNamespaces.TryGetValue(mount.Trim('/'), out string? mountNamespace)
                    && NamespaceId.TryParse(mountNamespace, out NamespaceId mountNs) && mountNs != ns)
                {
                    errors.Add(ServerMessages.ConfigTokenMountOtherNamespace.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), mount.Trim('/'), mountNamespace, t.Namespace));
                }
            }

            VaultTokenEntry entry = new()
            {
                Name = t.Name,
                TokenHash = t.TokenHash.ToLowerInvariant(),
                Namespace = ns,
                Permissions = ParsePermissions(t.Permissions, Setting(Vault, nameof(vault.Tokens), t.Name), errors),
            };
            foreach (string mount in t.Mounts)
            {
                entry.Mounts.Add(mount.Trim('/'));
            }

            options.Tokens.Add(entry);
        }

        return (options, cert);
    }

    /// <summary>
    /// Reports a SQLite store that could not be opened: the SQLite result code and SQLite's own short description of it
    /// (never the exception message or a stack trace). A busy or locked database, an I/O error, a full disk or a lack of
    /// memory may be gone at the next start and is also added to <paramref name="retryable"/>; anything else (a corrupt
    /// file, a file that is not a database, a read-only volume, a missing folder) needs the operator.
    /// </summary>
    /// <param name="setting">The store's setting.</param>
    /// <param name="ex">A <see cref="Microsoft.Data.Sqlite.SqliteException"/> or <see cref="StorageUnavailableException"/>.</param>
    /// <param name="errors">Receives the problem.</param>
    /// <param name="retryable">Receives the problem when a restart may fix it.</param>
    internal static void AddStoreOpenProblem(string setting, Exception ex, List<string> errors, ISet<string>? retryable)
    {
        string problem;
        bool transient;
        if (ex is Microsoft.Data.Sqlite.SqliteException sqlite)
        {
            int code = sqlite.SqliteErrorCode;
            problem = ServerMessages.ConfigCannotOpenSqlite.Filled(setting, ServerMessages.SqliteResult.Filled(code, SQLitePCL.raw.sqlite3_errstr(code).utf8_to_string()));
            transient = code is SqliteBusy or SqliteLocked or SqliteNoMemory or SqliteIoError or SqliteFull;
        }
        else
        {
            problem = ServerMessages.ConfigCannotOpenSqlite.Filled(setting, ex.GetType().Name);
            transient = ex is StorageUnavailableException;
        }

        errors.Add(problem);
        if (transient)
        {
            retryable?.Add(problem);
        }
    }

    // A reload's view of the new configuration: namespaces it adds (not running until a restart), the entries left out
    // because they refer to one, and the problems of settings that need a restart.
    private sealed class ReloadScope
    {
        public HashSet<NamespaceId> Pending { get; } = [];

        public List<(string Setting, string Namespace)> Deferred { get; } = [];

        public List<string> RestartProblems { get; } = [];
    }
}
