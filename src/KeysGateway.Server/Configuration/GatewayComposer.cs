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
using KeysGateway.Health;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Protection;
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
    public static async Task<GatewayRuntime> BuildAsync(GatewayConfiguration config, Func<string, string?> environment, CancellationToken ct, bool checkHealth = true)
    {
        List<string> errors = [];
        List<IDisposable> disposables = [];
        bool production = config.IsProduction;

        Dictionary<string, IMetadataStore> metadataStores = new(StringComparer.Ordinal);
        List<string> created = [];
        foreach ((string name, MetadataStoreConfiguration store) in config.MetadataStores)
        {
            switch (store.Type)
            {
                case "InMemory":
                    if (production)
                    {
                        errors.Add($"MetadataStores:{name}: the InMemory store is for development only.");
                    }

                    metadataStores[name] = new InMemoryMetadataStore();
                    break;
                case "Sqlite" when !string.IsNullOrWhiteSpace(store.Path):
                    try
                    {
                        if (!File.Exists(Path.GetFullPath(store.Path)))
                        {
                            created.Add($"MetadataStores:{name} ({store.Path})");
                        }

                        SqliteMetadataStore sqlite = await SqliteMetadataStore.OpenAsync(new SqliteMetadataStoreOptions { Path = store.Path }, ct).ConfigureAwait(false);
                        disposables.Add(sqlite);
                        metadataStores[name] = sqlite;
                    }
                    catch (Exception ex) when (ex is ArgumentException or IOException or InvalidOperationException or UnauthorizedAccessException)
                    {
                        errors.Add($"MetadataStores:{name}: cannot open the SQLite database: {ex.Message}");
                    }

                    break;
                case "Sqlite":
                    errors.Add($"MetadataStores:{name}: Path is required.");
                    break;
                default:
                    errors.Add($"MetadataStores:{name}: unknown type '{store.Type}'.");
                    break;
            }
        }

        Dictionary<string, (IMaterialStore Store, IKeyProtector Protector)> backends = new(StringComparer.Ordinal);
        List<SqliteMaterialBackup> backups = [];
        foreach ((string name, BackendConfiguration backend) in config.Backends)
        {
            if (backend.Store.Type == "SqliteMaterial" && !string.IsNullOrWhiteSpace(backend.Store.Path) && !File.Exists(Path.GetFullPath(backend.Store.Path)))
            {
                created.Add($"Backends:{name} ({backend.Store.Path})");
            }

            (IMaterialStore? store, IKeyProtector? protector) = await BackendFactory.BuildAsync(name, backend, production, environment, errors, disposables, backups, ct).ConfigureAwait(false);
            if (store is not null && protector is not null)
            {
                backends[name] = (store, protector);
            }
        }

        List<GatewayNamespace> namespaces = [];
        foreach ((string id, NamespaceConfiguration ns) in config.Namespaces)
        {
            if (!NamespaceId.TryParse(id, out NamespaceId nsId))
            {
                errors.Add($"Namespaces:{id}: invalid namespace identifier (lowercase letters, digits and single hyphens, 1-63 characters).");
                continue;
            }

            if (!backends.TryGetValue(ns.Backend, out (IMaterialStore Store, IKeyProtector Protector) backend))
            {
                errors.Add($"Namespaces:{id}: unknown or invalid backend '{ns.Backend}'.");
                continue;
            }

            if (!metadataStores.TryGetValue(ns.MetadataStore, out IMetadataStore? meta))
            {
                errors.Add($"Namespaces:{id}: unknown or invalid metadata store '{ns.MetadataStore}'.");
                continue;
            }

            DestroyPolicy? policy = ParseDestroyPolicy(ns.DestroyPolicy, $"Namespaces:{id}:DestroyPolicy", errors);
            if (policy is null)
            {
                continue;
            }

            string? rootKeyCheck = string.IsNullOrWhiteSpace(ns.RootKeyCheck) ? null : ns.RootKeyCheck.Trim();
            if (rootKeyCheck is not null
                && (rootKeyCheck.Length != KeysGateway.Core.Protection.NamespaceKeys.CheckValueLength || !rootKeyCheck.All(c => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c))))
            {
                errors.Add($"Namespaces:{id}:RootKeyCheck must be the {KeysGateway.Core.Protection.NamespaceKeys.CheckValueLength}-character lowercase hexadecimal value the gateway logs or 'admin check' prints.");
                continue;
            }

            namespaces.Add(new GatewayNamespace(nsId, meta, backend.Store, backend.Protector, new NamespaceOptions
            {
                AllowDestroy = ns.AllowDestroy,
                DestroyPolicy = policy,
                AllowGetWhenDeactivated = ns.AllowGetWhenDeactivated,
                RootKeyCheck = rootKeyCheck,
            }));
        }

        HashSet<NamespaceId> known = [.. namespaces.Select(n => n.Id)];
        KmipServerOptions? kmip = config.Kmip.Enabled ? BuildKmip(config.Kmip, known, environment, errors, disposables) : null;
        (VaultApiOptions? vault, X509Certificate2? vaultCert) = config.Vault.Enabled ? BuildVault(config.Vault, known, production, environment, errors, disposables) : (null, null);

        KeysGateway.Core.Diagnostics.PrincipalRateLimiter? rateLimiter = null;
        if (config.RateLimit.PermitsPerSecond < 0 || (config.RateLimit.PermitsPerSecond > 0 && config.RateLimit.Burst < config.RateLimit.PermitsPerSecond))
        {
            errors.Add("RateLimit: PermitsPerSecond must be 0 (off) or more, and Burst at least PermitsPerSecond.");
        }
        else if (config.RateLimit.PermitsPerSecond > 0)
        {
            rateLimiter = new KeysGateway.Core.Diagnostics.PrincipalRateLimiter(config.RateLimit.PermitsPerSecond, config.RateLimit.Burst);
            disposables.Add(rateLimiter);
        }

        KeysGateway.Core.Storage.PlaintextCache? plaintextCache = null;
        if (config.Cache.PlaintextTtl < TimeSpan.Zero || config.Cache.PlaintextTtl > KeysGateway.Core.Storage.PlaintextCache.MaxTtl)
        {
            errors.Add("Cache: PlaintextTtl must be from 0 (off) to 5 minutes.");
        }
        else if (config.Cache.PlaintextTtl > TimeSpan.Zero)
        {
            plaintextCache = new KeysGateway.Core.Storage.PlaintextCache(config.Cache.PlaintextTtl, TimeProvider.System);
            disposables.Add(plaintextCache);
        }

        if (config.ReconcileInterval < TimeSpan.FromSeconds(10) || config.ReconcileInterval > TimeSpan.FromDays(1))
        {
            errors.Add("ReconcileInterval must be from 10 seconds to 1 day.");
        }

        if (config.Health.Interval < TimeSpan.FromSeconds(5) || config.Health.Interval > TimeSpan.FromHours(1))
        {
            errors.Add("Health: Interval must be from 5 seconds to 1 hour.");
        }

        if (!string.IsNullOrEmpty(config.Health.Url))
        {
            if (!Uri.TryCreate(config.Health.Url, UriKind.Absolute, out Uri? healthUrl) || healthUrl.Scheme != Uri.UriSchemeHttp || EndpointAddress.Parse(healthUrl.Host) is null)
            {
                errors.Add("Health: Url must be an http:// URL with an IP address, localhost, 0.0.0.0 or [::] (the probe endpoint carries no secrets).");
            }
            else if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? vaultUrl) && vaultUrl.Port == healthUrl.Port)
            {
                errors.Add("Health: Url must use a different port from the Vault API.");
            }
        }

        if (config.Vault.Enabled && Uri.TryCreate(config.Vault.Url, UriKind.Absolute, out Uri? listen) && EndpointAddress.Parse(listen.Host) is null)
        {
            errors.Add("Vault: Url must use an IP address, localhost, 0.0.0.0 or [::] as its host.");
        }

        List<string> warnings = [];
        if (production)
        {
            // A new, empty database in Production usually means a volume that is not mounted or a mistyped path.
            warnings.AddRange(created.Select(c => $"Created a new, empty SQLite database for {c}. If this gateway already held keys, check that the right volume is mounted."));
        }

        HashSet<string> backupDirectories = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (SqliteMaterialBackup backup in backups.Where(b => !backupDirectories.Add(Path.GetFullPath(b.Directory))))
        {
            errors.Add($"Backends:{backup.Backend}: BackupDirectory is used by another SqliteMaterial backend; give each backend its own.");
        }

        if (plaintextCache is not null)
        {
            warnings.Add($"The plaintext cache is on (TTL {config.Cache.PlaintextTtl}): decrypted material stays in process memory for that long.");
        }

        if (errors.Count == 0 && checkHealth)
        {
            // KEK safety and reachability: an unsafe key or vault refuses Production start-up.
            IEnumerable<object> components = backends.Values.SelectMany(b => new object[] { b.Store, b.Protector }).Distinct();
            foreach (IBackendHealthCheck check in components.OfType<IBackendHealthCheck>())
            {
                using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(20));
                BackendHealth health;
                try
                {
                    health = await check.CheckHealthAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    health = new BackendHealth(BackendHealthStatus.Degraded, check.GetType().Name, ["the health check timed out"]);
                }

                string detail = $"{health.Component}: {string.Join("; ", health.Problems)}";
                switch (health.Status)
                {
                    case BackendHealthStatus.Unsafe when production:
                        errors.Add("Unsafe backend (refused in Production mode): " + detail);
                        break;
                    case BackendHealthStatus.Unsafe:
                        warnings.Add("Unsafe backend (allowed only in Development mode): " + detail);
                        break;
                    case BackendHealthStatus.Degraded:
                        warnings.Add("Backend currently unreachable: " + detail);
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

            throw new GatewayConfigurationException(errors);
        }

        Dictionary<string, IMaterialStore> materialStores = backends.ToDictionary(b => b.Key, b => b.Value.Store, StringComparer.Ordinal);
        return new GatewayRuntime(new NamespaceRegistry(namespaces), kmip, vault, vaultCert, disposables, warnings, backups, metadataStores, materialStores, rateLimiter, plaintextCache);
    }

    /// <summary>
    /// Builds the settings that can change without a restart: KMIP certificate, client CAs and client rules; Vault
    /// certificate and tokens. Everything is validated as at start-up; on any error nothing is returned.
    /// </summary>
    /// <param name="config">The new configuration.</param>
    /// <param name="known">The configured namespaces (namespaces themselves need a restart).</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <returns>The new settings; the caller owns the disposables.</returns>
    /// <exception cref="GatewayConfigurationException">The configuration is invalid.</exception>
    public static ReloadableSettings BuildReloadable(GatewayConfiguration config, IReadOnlyCollection<NamespaceId> known, Func<string, string?> environment)
    {
        List<string> errors = [];
        List<IDisposable> disposables = [];
        HashSet<NamespaceId> namespaces = [.. known];
        KmipServerOptions? kmip = config.Kmip.Enabled ? BuildKmip(config.Kmip, namespaces, environment, errors, disposables) : null;
        (VaultApiOptions? vault, X509Certificate2? vaultCert) = config.Vault.Enabled ? BuildVault(config.Vault, namespaces, config.IsProduction, environment, errors, disposables) : (null, null);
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
        foreach (string reloadable in (string[])["CertificatePath", "CertificateKeyPath", "TrustedClientCaPaths", "RevocationMode", "ClientRules", "CredentialPepperEnvironmentVariable"])
        {
            node["Kmip"]?.AsObject().Remove(reloadable);
        }

        foreach (string reloadable in (string[])["CertificatePath", "CertificateKeyPath", "Tokens"])
        {
            node["Vault"]?.AsObject().Remove(reloadable);
        }

        return node.ToJsonString();
    }

    private static DestroyPolicy? ParseDestroyPolicy(DestroyPolicyConfiguration c, string where, List<string> errors)
    {
        if (c.Days < 0 || c.Days > 3650 || c.BackendRecoveryDays < 0 || c.BackendRecoveryDays > 90)
        {
            errors.Add($"{where}: Days must be 0-3650 and BackendRecoveryDays 0-90.");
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
                errors.Add($"{where}: unknown Mode '{c.Mode}' (Grace, Immediate or Purge).");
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
                errors.Add($"{where}: unknown permission '{name}'.");
            }
        }

        return result;
    }

    private static X509Certificate2? LoadCertificate(string? certPath, string? keyPath, string where, List<string> errors, List<IDisposable> disposables)
    {
        if (string.IsNullOrWhiteSpace(certPath) || string.IsNullOrWhiteSpace(keyPath))
        {
            errors.Add($"{where}: CertificatePath and CertificateKeyPath are required.");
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
            errors.Add($"{where}: cannot load the certificate: {ex.Message}");
            return null;
        }
    }

    private static KmipServerOptions BuildKmip(
        KmipConfiguration kmip, HashSet<NamespaceId> known, Func<string, string?> environment, List<string> errors, List<IDisposable> disposables)
    {
        KmipServerOptions options = new() { Port = kmip.Port, MaxConnections = kmip.MaxConnections };
        if (kmip.Port is < 1 or > 65535)
        {
            errors.Add($"Kmip:Port must be from 1 to 65535 (got {kmip.Port}).");
        }

        if (kmip.MaxConnections is < 1 or > 100000)
        {
            errors.Add($"Kmip:MaxConnections must be from 1 to 100000 (got {kmip.MaxConnections}).");
        }

        if (Enum.TryParse(kmip.RevocationMode, ignoreCase: false, out X509RevocationMode revocation) && Enum.IsDefined(revocation))
        {
            options.RevocationMode = revocation;
        }
        else
        {
            errors.Add($"Kmip: RevocationMode must be NoCheck, Online or Offline (got '{kmip.RevocationMode}').");
        }

        if (!IPAddress.TryParse(kmip.Address, out IPAddress? address))
        {
            errors.Add($"Kmip:Address: invalid address '{kmip.Address}'.");
        }
        else
        {
            options.Address = address;
        }

        options.ServerCertificate = LoadCertificate(kmip.CertificatePath, kmip.CertificateKeyPath, "Kmip", errors, disposables);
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
                errors.Add($"Kmip:TrustedClientCaPaths: cannot load '{caPath}': {ex.Message}");
            }
        }

        if (options.TrustedClientRoots.Count == 0)
        {
            errors.Add("Kmip:TrustedClientCaPaths: at least one client CA is required (client certificates are mandatory).");
        }

        foreach (ClientRuleConfiguration rule in kmip.ClientRules)
        {
            if (!NamespaceId.TryParse(rule.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add($"Kmip:ClientRules:{rule.Name}: unknown namespace '{rule.Namespace}'.");
                continue;
            }

            options.ClientRules.Add(new KmipClientRule
            {
                Name = rule.Name,
                Namespace = ns,
                Permissions = ParsePermissions(rule.Permissions, $"Kmip:ClientRules:{rule.Name}", errors),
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
            string? pepper = environment(kmip.CredentialPepperEnvironmentVariable);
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
                errors.Add($"Kmip: client-rule credentials need a base64 pepper of at least 32 bytes in '{kmip.CredentialPepperEnvironmentVariable}'.");
            }
        }

        try
        {
            _ = new ClientCertificateAuthenticator(options);
        }
        catch (ArgumentException ex)
        {
            errors.Add("Kmip:ClientRules: " + ex.Message);
        }

        return options;
    }

    private static (VaultApiOptions? Options, X509Certificate2? Certificate) BuildVault(
        VaultConfiguration vault, HashSet<NamespaceId> known, bool production, Func<string, string?> environment, List<string> errors, List<IDisposable> disposables)
    {
        VaultApiOptions options = new();
        X509Certificate2? cert = null;
        if (!Uri.TryCreate(vault.Url, UriKind.Absolute, out Uri? url) || url.Scheme is not ("https" or "http"))
        {
            errors.Add($"Vault:Url: invalid URL '{vault.Url}'.");
        }
        else if (url.Scheme == "http")
        {
            if (production)
            {
                errors.Add("Vault:Url: plain HTTP is refused in Production mode; use https.");
            }
        }
        else
        {
            cert = LoadCertificate(vault.CertificatePath, vault.CertificateKeyPath, "Vault", errors, disposables);
        }

        string? pepper = environment(vault.TokenPepperEnvironmentVariable);
        if (string.IsNullOrEmpty(pepper))
        {
            errors.Add($"Vault: the token pepper environment variable '{vault.TokenPepperEnvironmentVariable}' is not set.");
        }
        else
        {
            try
            {
                options.TokenPepper = Convert.FromBase64String(pepper);
                if (options.TokenPepper.Length < 32)
                {
                    errors.Add("Vault: the token pepper must be at least 32 bytes.");
                }
            }
            catch (FormatException)
            {
                errors.Add("Vault: the token pepper is not valid base64.");
            }
        }

        foreach (MountConfiguration m in vault.Mounts)
        {
            string path = m.Path.Trim('/');
            if (path.Length == 0 || path.StartsWith("sys", StringComparison.Ordinal) || path.StartsWith("auth", StringComparison.Ordinal)
                || path.Split('/').Any(s => s.Length == 0 || s is "." or ".."))
            {
                errors.Add($"Vault:Mounts:{m.Path}: invalid mount path.");
                continue;
            }

            if (!NamespaceId.TryParse(m.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add($"Vault:Mounts:{m.Path}: unknown namespace '{m.Namespace}'.");
                continue;
            }

            if (!Enum.TryParse(m.WritePolicy, ignoreCase: false, out KvWritePolicy policy) || policy == KvWritePolicy.None)
            {
                errors.Add($"Vault:Mounts:{m.Path}: unknown write policy '{m.WritePolicy}'.");
                continue;
            }

            options.Mounts.Add(new KvMount(path, ns, policy) { MaxVersions = m.MaxVersions, CasRequired = m.CasRequired });
        }

        foreach (TokenConfiguration t in vault.Tokens)
        {
            if (!NamespaceId.TryParse(t.Namespace, out NamespaceId ns) || !known.Contains(ns))
            {
                errors.Add($"Vault:Tokens:{t.Name}: unknown namespace '{t.Namespace}'.");
                continue;
            }

            if (t.TokenHash.Length != 64 || !t.TokenHash.All(char.IsAsciiHexDigit))
            {
                errors.Add($"Vault:Tokens:{t.Name}: TokenHash must be 64 hexadecimal characters (see 'token create').");
                continue;
            }

            VaultTokenEntry entry = new()
            {
                Name = t.Name,
                TokenHash = t.TokenHash.ToLowerInvariant(),
                Namespace = ns,
                Permissions = ParsePermissions(t.Permissions, $"Vault:Tokens:{t.Name}", errors),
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
