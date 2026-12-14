using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

using KeysGateway.Kmip.Hosting;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;
using KeysGateway.Vault;

using Microsoft.Extensions.Primitives;

namespace KeysGateway.Server.Reload;

/// <summary>
/// Applies configuration changes that do not need a restart: KMIP server certificate, client CAs,
/// revocation mode, client rules and credential pepper; Vault certificate and tokens. It reacts to configuration reloads (for example an edited
/// <c>appsettings.json</c>) and to certificate files replaced in place, which a configuration reload does not see.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>The reloadable settings of a new configuration are validated exactly as at start-up; if anything is wrong
/// there, the running settings stay and the problems are logged. A client rule or token for a namespace that the same
/// edit adds is left out until the restart (event 6030), and invalid restart-only settings are reported (event 6031)
/// without blocking the rest, so that a revocation in the same edit applies at once.</item>
/// <item>Changes that need a restart (stores, backends, namespaces, mounts, endpoints, limits) are logged as a warning
/// and otherwise ignored.</item>
/// <item>Open KMIP connections re-match their client certificate against the new client rules at their next request
/// (a removed or narrowed rule applies to them too); a removed CA or a stricter revocation mode applies to new
/// connections, since the chain is checked at the handshake.</item>
/// </list>
/// </remarks>
internal sealed class ConfigurationReloader : BackgroundService
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(1);

    private readonly IConfiguration configuration;
    private readonly string contentRoot;
    private readonly Func<string, string?> environment;
    private readonly IReadOnlyCollection<NamespaceId> namespaces;
    private readonly KmipTlsListener? kmip;
    private readonly VaultTokenAuthenticator? vaultTokens;
    private readonly CertificateHolder? vaultCertificate;
    private readonly TimeSpan filePollInterval;
    private readonly ILogger<ConfigurationReloader> logger;
    private readonly SemaphoreSlim changed = new(0, 1);
    private readonly List<(DateTimeOffset Retired, IDisposable Item)> retired = [];
    private readonly string startupFingerprint;
    private List<IDisposable> live = [];
    private string? warnedFingerprint;
    private string fileStamp;
    private string? lastBindProblem;
    private HashSet<string> ruleNames;
    private HashSet<string> tokenNames;

    public ConfigurationReloader(
        IConfiguration configuration,
        GatewayConfiguration startup,
        string contentRoot,
        Func<string, string?> environment,
        IReadOnlyCollection<NamespaceId> namespaces,
        KmipTlsListener? kmip,
        VaultTokenAuthenticator? vaultTokens,
        CertificateHolder? vaultCertificate,
        TimeSpan filePollInterval,
        ILogger<ConfigurationReloader> logger)
    {
        this.configuration = configuration;
        this.contentRoot = contentRoot;
        this.environment = environment;
        this.namespaces = namespaces;
        this.kmip = kmip;
        this.vaultTokens = vaultTokens;
        this.vaultCertificate = vaultCertificate;
        this.filePollInterval = filePollInterval;
        this.logger = logger;
        startupFingerprint = GatewayComposer.RestartFingerprint(startup);
        fileStamp = FileStamp(startup);
        ruleNames = new(startup.Kmip.ClientRules.Select(r => r.Name), StringComparer.Ordinal);
        tokenNames = new(startup.Vault.Tokens.Select(t => t.Name), StringComparer.Ordinal);
    }

    /// <summary>Reads the configuration and applies the reloadable settings once.</summary>
    /// <returns><see langword="true"/> if the new settings were applied.</returns>
    public bool ReloadNow()
    {
        long started = Stopwatch.GetTimestamp();
        if (!ConfigurationBinding.TryBind(configuration, contentRoot, out GatewayConfiguration? bound, out string? bindProblem))
        {
            // A value of the wrong type (an operator's typo) is an invalid edit like any other: the running settings
            // stay, and the gateway keeps running.
            lastBindProblem = bindProblem;
            logger.LogConfigurationInvalid(Problems: bindProblem!);
            return false;
        }

        lastBindProblem = null;
        GatewayConfiguration next = bound!;
        fileStamp = FileStamp(next);

        string fingerprint = GatewayComposer.RestartFingerprint(next);
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogReloadFingerprint(ShortHash(startupFingerprint), ShortHash(fingerprint), warnedFingerprint is null ? "-" : ShortHash(warnedFingerprint));
        }

        if (fingerprint != startupFingerprint && fingerprint != warnedFingerprint)
        {
            warnedFingerprint = fingerprint;
            logger.LogConfigurationNeedsRestart();
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogReloadRestartSettingsChanged(string.Join(", ", ChangedSections(startupFingerprint, fingerprint)));
            }
        }
        else if (fingerprint != startupFingerprint)
        {
            logger.LogReloadRestartAlreadyReported();
        }

        ReloadableSettings settings;
        try
        {
            settings = GatewayComposer.BuildReloadable(next, namespaces, environment, logger);
        }
        catch (GatewayConfigurationException ex)
        {
            logger.LogConfigurationInvalid(Problems: string.Join(" | ", ex.Errors));
            return false;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            // Not expected (the composer reports problems as GatewayConfigurationException), but a reload must never
            // stop the gateway: the type only, as the message could quote a file's content.
            logger.LogConfigurationInvalid(Problems: ex.GetType().Name);
            return false;
        }

        // Entries for a namespace that this edit adds, and problems of restart-only settings, do not block the rest: a
        // token or rule removed in the same edit must stop working at once.
        foreach ((string setting, string ns) in settings.Deferred)
        {
            logger.LogReloadEntryDeferred(setting, ns);
        }

        if (settings.RestartProblems.Count > 0)
        {
            logger.LogReloadRestartSettingsInvalid(string.Join(" | ", settings.RestartProblems));
        }

        try
        {
            if (kmip is not null && settings.Kmip is not null)
            {
                kmip.Reload(settings.Kmip);
                if (settings.Kmip.ServerCertificate is { } kmipCert)
                {
                    logger.LogReloadKmipApplied(kmipCert.Subject, kmipCert.Thumbprint, Expiry(kmipCert), settings.Kmip.TrustedClientRoots.Count, settings.Kmip.RevocationMode.ToString());
                }
            }
            else if (settings.Kmip is not null)
            {
                logger.LogReloadNotRunning(nameof(GatewayConfiguration.Kmip));
            }
            else if (kmip is not null)
            {
                // KMIP is disabled in the new configuration: stopping the listener needs a restart, but no client rule
                // may outlive the edit that removed it.
                kmip.RefuseAllClients();
                logger.LogReloadSectionDisabled(nameof(GatewayConfiguration.Kmip));
            }

            if (vaultTokens is not null && settings.VaultTokens is not null)
            {
                vaultTokens.ReplaceTokens(settings.VaultTokens);
            }
            else if (settings.VaultTokens is not null)
            {
                logger.LogReloadNotRunning(nameof(GatewayConfiguration.Vault));
            }
            else if (vaultTokens is not null)
            {
                vaultTokens.ReplaceTokens([]);
                logger.LogReloadSectionDisabled(nameof(GatewayConfiguration.Vault));
            }

            if (vaultCertificate is not null && settings.VaultCertificate is not null)
            {
                vaultCertificate.Current = settings.VaultCertificate;
                logger.LogReloadVaultCertificateApplied(settings.VaultCertificate.Subject, settings.VaultCertificate.Thumbprint, Expiry(settings.VaultCertificate));
            }
        }
        catch (ArgumentException ex)
        {
            // Part of the new settings may already be live, so both the old and the new certificates stay in use.
            logger.LogConfigurationInvalid(Problems: ex.Message);
            lock (retired)
            {
                live.AddRange(settings.Disposables);
            }

            return false;
        }

        // The previous certificates are no longer used for new handshakes.
        List<IDisposable> previous;
        lock (retired)
        {
            previous = live;
            live = [.. settings.Disposables];
        }

        Retire(previous);

        if (kmip is not null && settings.Kmip is not null)
        {
            ruleNames = ReportChanges(ruleNames, settings.Kmip.ClientRules.Select(r => r.Name), logger.LogReloadKmipRulesChanged);
        }

        if (vaultTokens is not null && settings.VaultTokens is not null)
        {
            tokenNames = ReportChanges(tokenNames, settings.VaultTokens.Select(t => t.Name), logger.LogReloadVaultTokensChanged);
        }

        logger.LogConfigurationReloaded(Rules: settings.Kmip?.ClientRules.Count ?? 0, Tokens: settings.VaultTokens?.Count ?? 0);
        logger.LogReloadApplied(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        return true;
    }

    // Short SHA-256 prefix of a restart fingerprint: enough to compare fingerprints in a log, no configuration content.
    private static string ShortHash(string fingerprint) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(fingerprint)))[..12];

    private static string Expiry(X509Certificate2 certificate) => certificate.NotAfter.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture);

    // The configuration sections (and their entries or options, one level down) whose restart-only settings differ.
    private static List<string> ChangedSections(string running, string next)
    {
        JsonObject a = JsonNode.Parse(running)!.AsObject();
        JsonObject b = JsonNode.Parse(next)!.AsObject();
        List<string> sections = [];
        foreach (string section in a.Select(p => p.Key).Union(b.Select(p => p.Key), StringComparer.Ordinal))
        {
            JsonNode? x = a[section];
            JsonNode? y = b[section];
            if (JsonNode.DeepEquals(x, y))
            {
                continue;
            }

            if (x is JsonObject xo && y is JsonObject yo)
            {
                sections.AddRange(xo.Select(p => p.Key).Union(yo.Select(p => p.Key), StringComparer.Ordinal)
                    .Where(k => !JsonNode.DeepEquals(xo[k], yo[k]))
                    .Select(k => GatewayComposer.Setting(section, k)));
            }
            else
            {
                sections.Add(section);
            }
        }

        return sections;
    }

    // Logs which names were added and removed, and returns the new set.
    private static HashSet<string> ReportChanges(HashSet<string> before, IEnumerable<string> names, Action<int, string, string> log)
    {
        HashSet<string> after = new(names, StringComparer.Ordinal);
        string added = string.Join(", ", after.Except(before, StringComparer.Ordinal).Order(StringComparer.Ordinal));
        string removed = string.Join(", ", before.Except(after, StringComparer.Ordinal).Order(StringComparer.Ordinal));
        log(after.Count, added.Length == 0 ? "-" : added, removed.Length == 0 ? "-" : removed);
        return after;
    }

    public override void Dispose()
    {
        changed.Dispose();
        lock (retired)
        {
            foreach (IDisposable d in retired.Select(r => r.Item).Concat(live))
            {
                d.Dispose();
            }

            live.Clear();

            retired.Clear();
        }

        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using IDisposable subscription = ChangeToken.OnChange(configuration.GetReloadToken, Signal);
        logger.LogReloadWatching(filePollInterval.ToString("c", CultureInfo.InvariantCulture));
        while (!stoppingToken.IsCancellationRequested)
        {
            bool signalled = await changed.WaitAsync(filePollInterval, stoppingToken).ConfigureAwait(false);
            if (signalled)
            {
                logger.LogReloadConfigurationChanged();
            }
            else
            {
                if (!ConfigurationBinding.TryBind(configuration, contentRoot, out GatewayConfiguration? current, out string? problem))
                {
                    // Reported once by ReloadNow; the poll does not repeat it every interval.
                    if (problem == lastBindProblem)
                    {
                        continue;
                    }
                }
                else if (FileStamp(current!) is var stamp && stamp == fileStamp)
                {
                    logger.LogReloadFilesUnchanged(stamp.Length == 0 ? 0 : stamp.Split('|').Length);
                    continue;
                }

                logger.LogReloadFilesChanged();
            }

            // Editors often write a file several times; wait until the burst is over.
            logger.LogReloadDebounce(Debounce.TotalMilliseconds);
            await Task.Delay(Debounce, stoppingToken).ConfigureAwait(false);
            while (changed.CurrentCount > 0)
            {
                await changed.WaitAsync(stoppingToken).ConfigureAwait(false);
            }

            try
            {
                ReloadNow();
            }
#pragma warning disable CA1031 // Last resort: a failed reload must never fault the hosted service, which would stop the gateway.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                logger.LogConfigurationInvalid(Problems: ex.GetType().Name);
            }
        }
    }

    // Last-write times of every certificate, CA and pepper file the reloadable settings read.
    private static string FileStamp(GatewayConfiguration config)
    {
        IEnumerable<string?> files = [config.Kmip.CertificatePath, config.Kmip.CertificateKeyPath, .. config.Kmip.TrustedClientCaPaths, config.Vault.CertificatePath, config.Vault.CertificateKeyPath, config.Kmip.CredentialPepperFile];
        return string.Join("|", files.Where(f => !string.IsNullOrEmpty(f)).Select(f => f + "@" + (File.Exists(f) ? File.GetLastWriteTimeUtc(f).Ticks : 0)));
    }

    // Certificates are only needed during a handshake (at most the handshake timeout), so a replaced set is released
    // once it has been out of use for a minute; holding every set until shutdown would grow without bound.
    private void Retire(IReadOnlyList<IDisposable> items)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (retired)
        {
            int released = 0;
            foreach ((DateTimeOffset when, IDisposable item) in retired.Where(r => now - r.Retired > TimeSpan.FromMinutes(1)).ToList())
            {
                item.Dispose();
                retired.Remove((when, item));
                released++;
            }

            retired.AddRange(items.Select(i => (now, i)));
            logger.LogReloadRetired(released, retired.Count);
        }
    }

    private void Signal()
    {
        try
        {
            changed.Release();
        }
        catch (SemaphoreFullException)
        {
            // A reload is already pending.
        }
        catch (ObjectDisposedException)
        {
            // Shutting down.
        }
    }
}
