using KeysGateway.Kmip.Hosting;
using KeysGateway.Server.Configuration;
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
/// <item>A new configuration is validated exactly as at start-up; if anything is wrong, the running settings stay and
/// the problems are logged.</item>
/// <item>Changes that need a restart (stores, backends, namespaces, mounts, endpoints, limits) are logged as a warning
/// and otherwise ignored.</item>
/// <item>Open KMIP connections re-match their client certificate against the new client rules at their next request
/// (a removed or narrowed rule applies to them too); a removed CA or a stricter revocation mode applies to new
/// connections, since the chain is checked at the handshake.</item>
/// </list>
/// </remarks>
internal sealed partial class ConfigurationReloader : BackgroundService
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(1);

    private readonly IConfiguration configuration;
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

    public ConfigurationReloader(
        IConfiguration configuration,
        GatewayConfiguration startup,
        Func<string, string?> environment,
        IReadOnlyCollection<NamespaceId> namespaces,
        KmipTlsListener? kmip,
        VaultTokenAuthenticator? vaultTokens,
        CertificateHolder? vaultCertificate,
        TimeSpan filePollInterval,
        ILogger<ConfigurationReloader> logger)
    {
        this.configuration = configuration;
        this.environment = environment;
        this.namespaces = namespaces;
        this.kmip = kmip;
        this.vaultTokens = vaultTokens;
        this.vaultCertificate = vaultCertificate;
        this.filePollInterval = filePollInterval;
        this.logger = logger;
        startupFingerprint = GatewayComposer.RestartFingerprint(startup);
        fileStamp = FileStamp(startup);
    }

    /// <summary>Reads the configuration and applies the reloadable settings once.</summary>
    /// <returns><see langword="true"/> if the new settings were applied.</returns>
    public bool ReloadNow()
    {
        GatewayConfiguration next = new();
        configuration.GetSection(GatewayConfiguration.SectionName).Bind(next);
        fileStamp = FileStamp(next);

        string fingerprint = GatewayComposer.RestartFingerprint(next);
        if (fingerprint != startupFingerprint && fingerprint != warnedFingerprint)
        {
            warnedFingerprint = fingerprint;
            LogNeedsRestart();
        }

        ReloadableSettings settings;
        try
        {
            settings = GatewayComposer.BuildReloadable(next, namespaces, environment);
        }
        catch (GatewayConfigurationException ex)
        {
            LogInvalid(string.Join(" | ", ex.Errors));
            return false;
        }

        try
        {
            if (kmip is not null && settings.Kmip is not null)
            {
                kmip.Reload(settings.Kmip);
            }

            if (vaultTokens is not null && settings.VaultTokens is not null)
            {
                vaultTokens.ReplaceTokens(settings.VaultTokens);
            }

            if (vaultCertificate is not null && settings.VaultCertificate is not null)
            {
                vaultCertificate.Current = settings.VaultCertificate;
            }
        }
        catch (ArgumentException ex)
        {
            // Part of the new settings may already be live, so both the old and the new certificates stay in use.
            LogInvalid(ex.Message);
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

        LogReloaded(settings.Kmip?.ClientRules.Count ?? 0, settings.VaultTokens?.Count ?? 0);
        return true;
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
        while (!stoppingToken.IsCancellationRequested)
        {
            bool signalled = await changed.WaitAsync(filePollInterval, stoppingToken).ConfigureAwait(false);
            if (!signalled)
            {
                GatewayConfiguration current = new();
                configuration.GetSection(GatewayConfiguration.SectionName).Bind(current);
                if (FileStamp(current) == fileStamp)
                {
                    continue;
                }
            }

            // Editors often write a file several times; wait until the burst is over.
            await Task.Delay(Debounce, stoppingToken).ConfigureAwait(false);
            while (changed.CurrentCount > 0)
            {
                await changed.WaitAsync(stoppingToken).ConfigureAwait(false);
            }

            ReloadNow();
        }
    }

    // Last-write times of every certificate and CA file the reloadable settings read.
    private static string FileStamp(GatewayConfiguration config)
    {
        IEnumerable<string?> files = [config.Kmip.CertificatePath, config.Kmip.CertificateKeyPath, .. config.Kmip.TrustedClientCaPaths, config.Vault.CertificatePath, config.Vault.CertificateKeyPath];
        return string.Join("|", files.Where(f => !string.IsNullOrEmpty(f)).Select(f => f + "@" + (File.Exists(f) ? File.GetLastWriteTimeUtc(f).Ticks : 0)));
    }

    // Certificates are only needed during a handshake (at most the handshake timeout), so a replaced set is released
    // once it has been out of use for a minute; holding every set until shutdown would grow without bound.
    private void Retire(IReadOnlyList<IDisposable> items)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (retired)
        {
            foreach ((DateTimeOffset when, IDisposable item) in retired.Where(r => now - r.Retired > TimeSpan.FromMinutes(1)).ToList())
            {
                item.Dispose();
                retired.Remove((when, item));
            }

            retired.AddRange(items.Select(i => (now, i)));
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

    [LoggerMessage(EventId = 6001, Level = LogLevel.Information, Message = "Configuration reloaded: {Rules} KMIP client rule(s), {Tokens} Vault token(s)")]
    private partial void LogReloaded(int rules, int tokens);

    [LoggerMessage(EventId = 6002, Level = LogLevel.Error, Message = "The changed configuration is invalid and was not applied; the running settings stay: {Problems}")]
    private partial void LogInvalid(string problems);

    [LoggerMessage(EventId = 6003, Level = LogLevel.Warning, Message = "The configuration changed in settings that need a restart (stores, backends, namespaces, mounts, endpoints or limits); they take effect after the next restart")]
    private partial void LogNeedsRestart();
}
