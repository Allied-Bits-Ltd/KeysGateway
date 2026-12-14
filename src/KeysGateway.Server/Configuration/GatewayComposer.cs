using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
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
                else if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? vaultUrl) && vaultUrl.Port == healthUrl.Port)
                {
                    errors.Add(ServerMessages.ConfigHealthPortConflict.Filled(nameof(config.Health), nameof(config.Health.Url)));
                }
            }

            if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? listen) && EndpointAddress.Parse(listen.Host) is null)
            {
                errors.Add(ServerMessages.ConfigInvalidVaultHost.Filled(nameof(config.Vault), nameof(config.Vault.Url)));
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

            (IMaterialStore? store, IKeyProtector? protector) = await BackendFactory.BuildAsync(name, backend, production, environment, errors, disposables, backups, loggers, ct).ConfigureAwait(false);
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
            throw new GatewayConfigurationException(errors);
        }

        logger.LogComposerBuilt(Stopwatch.GetElapsedTime(started).TotalMilliseconds, namespaces.Count, backups.Count, warnings.Count);
        Dictionary<string, IMaterialStore> materialStores = backends.ToDictionary(b => b.Key, b => b.Value.Store, StringComparer.Ordinal);
        return new GatewayRuntime(new NamespaceRegistry(namespaces), kmip, vault, vaultCert, disposables, warnings, backups, metadataStores, materialStores, rateLimiter, plaintextCache, transitKeyCache);
    }

    /// <summary>
    /// Builds the settings that can change without a restart: KMIP certificate, client CAs and client rules; Vault
    /// certificate and tokens. Everything is validated as at start-up; on any error nothing is returned.
    /// </summary>
    /// <param name="config">The new configuration.</param>
    /// <param name="known">The configured namespaces (namespaces themselves need a restart).</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="logger">The logger for the build outcome, or <see langword="null"/> for none.</param>
    /// <returns>The new settings; the caller owns the disposables.</returns>
    /// <exception cref="GatewayConfigurationException">The configuration is invalid.</exception>
    public static ReloadableSettings BuildReloadable(GatewayConfiguration config, IReadOnlyCollection<NamespaceId> known, Func<string, string?> environment, ILogger? logger = null)
    {
        List<string> errors = [];
        List<IDisposable> disposables = [];
        HashSet<NamespaceId> namespaces = [.. known];
        List<string> warnings = []; // the pepper warnings are reported at start-up only
        KmipServerOptions? kmip = config.Kmip.Enabled ? BuildKmip(config.Kmip, namespaces, environment, errors, warnings, disposables) : null;
        (VaultApiOptions? vault, X509Certificate2? vaultCert) = config.Vault.Enabled ? BuildVault(config.Vault, namespaces, config.IsProduction, environment, errors, warnings, disposables) : (null, null);
        logger?.LogComposerReloadableBuilt(kmip?.ClientRules.Count ?? 0, vault?.Tokens.Count ?? 0, errors.Count);
        if (errors.Count > 0)
        {
            foreach (IDisposable d in disposables)
            {
                d.Dispose();
            }

            throw new GatewayConfigurationException(errors);
        }

        return new ReloadableSettings(kmip, vault is null ? null : [.. vault.Tokens], vaultCert, disposables);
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
            if (Enum.TryParse(name, ignoreCase: false, out GatewayPermissions p))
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

    private static X509Certificate2? LoadCertificate(string? certPath, string? keyPath, string where, List<string> errors, List<IDisposable> disposables)
    {
        if (string.IsNullOrWhiteSpace(certPath) || string.IsNullOrWhiteSpace(keyPath))
        {
            errors.Add(ServerMessages.ConfigTwoOptionsRequired.Filled(where, nameof(KmipConfiguration.CertificatePath), nameof(KmipConfiguration.CertificateKeyPath)));
            return null;
        }

        try
        {
            using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(certPath, keyPath);
            byte[] pfx = pem.Export(X509ContentType.Pkcs12, string.Empty);
            try
            {
                // Round-trip through PKCS#12 so the key is usable by SChannel on Windows.
                X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(pfx, string.Empty);
                disposables.Add(cert);
                return cert;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            errors.Add(ServerMessages.ConfigCannotLoadCertificate.Filled(where, ex.Message));
            return null;
        }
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

        string? secret = SecretFiles.ReadSecret(file, out string? problem);
        if (problem is not null)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(setting, problem));
        }

        return secret;
    }

    private static KmipServerOptions BuildKmip(
        KmipConfiguration kmip, HashSet<NamespaceId> known, Func<string, string?> environment, List<string> errors, List<string> warnings, List<IDisposable> disposables)
    {
        KmipServerOptions options = new() { Port = kmip.Port, MaxConnections = kmip.MaxConnections };
        if (kmip.Port is < 1 or > 65535)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.Port)), 1, 65535, kmip.Port));
        }

        if (kmip.MaxConnections is < 1 or > 100000)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.MaxConnections)), 1, 100000, kmip.MaxConnections));
        }

        if (kmip.IdleTimeoutSeconds is < 0 or > MaxIdleTimeoutSeconds)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Setting(Kmip, nameof(kmip.IdleTimeoutSeconds)), 0, MaxIdleTimeoutSeconds, kmip.IdleTimeoutSeconds));
        }
        else
        {
            options.IdleTimeout = kmip.IdleTimeoutSeconds == 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(kmip.IdleTimeoutSeconds);
        }

        if (Enum.TryParse(kmip.RevocationMode, ignoreCase: false, out X509RevocationMode revocation) && Enum.IsDefined(revocation))
        {
            options.RevocationMode = revocation;
        }
        else
        {
            errors.Add(ServerMessages.ConfigInvalidRevocationMode.Filled(Kmip, nameof(kmip.RevocationMode), kmip.RevocationMode));
        }

        if (!IPAddress.TryParse(kmip.Address, out IPAddress? address))
        {
            errors.Add(ServerMessages.ConfigInvalidAddress.Filled(Setting(Kmip, nameof(kmip.Address)), kmip.Address));
        }
        else
        {
            options.Address = address;
        }

        options.ServerCertificate = LoadCertificate(kmip.CertificatePath, kmip.CertificateKeyPath, Kmip, errors, disposables);
        foreach (string caPath in kmip.TrustedClientCaPaths)
        {
            try
            {
                X509Certificate2Collection cas = [];
                cas.ImportFromPemFile(caPath);
                options.TrustedClientRoots.AddRange(cas);
            }
            catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
            {
                errors.Add(ServerMessages.ConfigCannotLoadCa.Filled(Setting(Kmip, nameof(kmip.TrustedClientCaPaths)), caPath, ex.Message));
            }
        }

        if (options.TrustedClientRoots.Count == 0)
        {
            errors.Add(ServerMessages.ConfigNoClientCa.Filled(Setting(Kmip, nameof(kmip.TrustedClientCaPaths))));
        }

        foreach (ClientRuleConfiguration rule in kmip.ClientRules)
        {
            if (!NamespaceId.TryParse(rule.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Kmip, nameof(kmip.ClientRules), rule.Name), rule.Namespace));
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
        VaultConfiguration vault, HashSet<NamespaceId> known, bool production, Func<string, string?> environment, List<string> errors, List<string> warnings, List<IDisposable> disposables)
    {
        VaultApiOptions options = new();
        X509Certificate2? cert = null;
        if (!Uri.TryCreate(vault.Url, UriKind.Absolute, out Uri? url) || url.Scheme is not ("https" or "http"))
        {
            errors.Add(ServerMessages.ConfigInvalidVaultUrl.Filled(Setting(Vault, nameof(vault.Url)), vault.Url));
        }
        else if (url.Scheme == "http")
        {
            if (production)
            {
                errors.Add(ServerMessages.ConfigPlainHttpRefused.Filled(Setting(Vault, nameof(vault.Url))));
            }
        }
        else
        {
            cert = LoadCertificate(vault.CertificatePath, vault.CertificateKeyPath, Vault, errors, disposables);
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

        foreach (MountConfiguration m in vault.Mounts)
        {
            string path = m.Path.Trim('/');
            if (path.Length == 0 || path.StartsWith("sys", StringComparison.Ordinal) || path.StartsWith("auth", StringComparison.Ordinal)
                || path.Split('/').Any(s => s.Length == 0 || s is "." or ".."))
            {
                errors.Add(ServerMessages.ConfigInvalidMountPath.Filled(Setting(Vault, nameof(vault.Mounts), m.Path)));
                continue;
            }

            if (!NamespaceId.TryParse(m.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Vault, nameof(vault.Mounts), m.Path), m.Namespace));
                continue;
            }

            string mountSetting = Setting(Vault, nameof(vault.Mounts), m.Path);
            bool transit = string.Equals(m.Type, MountConfiguration.TransitType, StringComparison.Ordinal);
            if (!transit && !string.Equals(m.Type, MountConfiguration.KvType, StringComparison.Ordinal))
            {
                errors.Add(ServerMessages.ConfigUnknownMountType.Filled(Setting(mountSetting, nameof(m.Type)), m.Type));
                continue;
            }

            // No two mounts of one namespace may share a path, whatever their types.
            if (options.Mounts.Any(k => k.Namespace == ns && k.Path == path) || options.TransitMounts.Any(k => k.Namespace == ns && k.Path == path))
            {
                errors.Add(ServerMessages.ConfigDuplicateMountPath.Filled(mountSetting, ns.Value));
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
                        errors.Add(ServerMessages.ConfigTransitMountSetting.Filled(Setting(mountSetting, option), option));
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
            if (!Enum.TryParse(writePolicy, ignoreCase: false, out KvWritePolicy policy) || policy == KvWritePolicy.None)
            {
                errors.Add(ServerMessages.ConfigUnknownWritePolicy.Filled(mountSetting, writePolicy));
                continue;
            }

            options.Mounts.Add(new KvMount(path, ns, policy) { MaxVersions = m.MaxVersions, CasRequired = m.CasRequired, Description = m.Description });
        }

        foreach (TokenConfiguration t in vault.Tokens)
        {
            if (!NamespaceId.TryParse(t.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add(ServerMessages.ConfigUnknownNamespace.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), t.Namespace));
                continue;
            }

            if (t.TokenHash.Length != 64 || !t.TokenHash.All(char.IsAsciiHexDigit))
            {
                errors.Add(ServerMessages.ConfigInvalidTokenHash.Filled(Setting(Vault, nameof(vault.Tokens), t.Name), nameof(t.TokenHash), CommandLines.TokenCreate));
                continue;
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
}
