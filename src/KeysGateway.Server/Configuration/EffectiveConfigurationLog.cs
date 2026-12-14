using System.Globalization;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Logs the effective configuration at Debug level, so that the log of a remote server shows what it runs with.
/// </summary>
/// <remarks>
/// Only names, types, identifiers, endpoints, paths, counts and switches are logged. Never environment-variable values,
/// peppers, token or password hashes, development keys or credential secrets: for those only the name of the variable
/// or of the match criterion appears.
/// </remarks>
internal static class EffectiveConfigurationLog
{
    private const string None = "-";

    /// <summary>Writes the configuration summary.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="logger">The logger.</param>
    public static void Write(GatewayConfiguration config, ILogger logger)
    {
        if (!logger.IsEnabled(LogLevel.Debug))
        {
            return;
        }

        logger.LogEffectiveConfiguration(config.Mode, Flag(config.IsProduction), config.MetadataStores.Count, config.Backends.Count, config.Namespaces.Count);
        foreach ((string name, MetadataStoreConfiguration store) in config.MetadataStores.OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            logger.LogEffectiveMetadataStore(name, store.Type, Text(store.Path));
        }

        foreach ((string name, BackendConfiguration backend) in config.Backends.OrderBy(b => b.Key, StringComparer.Ordinal))
        {
            MaterialStoreConfiguration s = backend.Store;
            string location = Text(s.Type switch
            {
                "AwsSecretsManager" => s.Region,
                "AzureKeyVaultSecrets" => s.VaultUri,
                "SqliteMaterial" => s.Path,
                _ => null,
            });
            logger.LogEffectiveBackendStore(name, s.Type, location, Text(s.Prefix), Text(s.KmsKeyId), s.CacheCapacity);

            ProtectorConfiguration p = backend.Protector;
            logger.LogEffectiveBackendProtector(name, p.Type, Text(p.KeyId), Text(p.Region), Text(p.Algorithm), p.AllowedKeyArns.Count, Text(p.DevelopmentKeyEnvironmentVariable));
            if (s.Type == "AzureKeyVaultSecrets" || p.Type == "AzureKeyVaultKey")
            {
                AzureCredentialConfiguration c = backend.AzureCredential;
                logger.LogEffectiveAzureCredential(name, c.Kind, Text(c.ClientId), Text(c.TenantId));
            }
        }

        foreach ((string id, NamespaceConfiguration ns) in config.Namespaces.OrderBy(n => n.Key, StringComparer.Ordinal))
        {
            logger.LogEffectiveNamespace(
                id,
                ns.Backend,
                ns.MetadataStore,
                ns.DestroyPolicy.Mode,
                ns.DestroyPolicy.Days,
                ns.DestroyPolicy.BackendRecoveryDays,
                Flag(ns.AllowDestroy),
                Flag(ns.AllowGetWhenDeactivated),
                Flag(!string.IsNullOrWhiteSpace(ns.RootKeyCheck)));
        }

        KmipConfiguration kmip = config.Kmip;
        logger.LogEffectiveKmip(
            Flag(kmip.Enabled),
            kmip.Address,
            kmip.Port,
            kmip.MaxConnections,
            kmip.IdleTimeoutSeconds,
            kmip.RevocationMode,
            kmip.TrustedClientCaPaths.Count,
            kmip.ClientRules.Count,
            List(kmip.ClientRules.Select(r => r.Name)),
            Text(kmip.CredentialPepperFile));
        foreach (ClientRuleConfiguration rule in kmip.ClientRules)
        {
            logger.LogEffectiveKmipRule(rule.Name, rule.Namespace, Permissions(rule.Permissions), List(Criteria(rule)));
        }

        VaultConfiguration vault = config.Vault;
        logger.LogEffectiveVault(Flag(vault.Enabled), vault.Url, vault.Mounts.Count, vault.Tokens.Count, List(vault.Tokens.Select(t => t.Name)), Text(vault.TokenPepperFile), vault.TokenPepperEnvironmentVariable);
        foreach (MountConfiguration mount in vault.Mounts)
        {
            if (string.Equals(mount.Type, MountConfiguration.TransitType, StringComparison.Ordinal))
            {
                logger.LogEffectiveVaultTransitMount(mount.Path, mount.Namespace);
            }
            else
            {
                logger.LogEffectiveVaultMount(mount.Path, mount.Namespace, mount.WritePolicy ?? MountConfiguration.DefaultWritePolicy, mount.MaxVersions, Flag(mount.CasRequired));
            }
        }

        foreach (TokenConfiguration token in vault.Tokens)
        {
            logger.LogEffectiveVaultToken(token.Name, token.Namespace, Permissions(token.Permissions), token.Mounts.Count == 0 ? ServerMessages.EffectiveAllKvMounts.CurrentValue : List(token.Mounts));
        }

        logger.LogEffectiveHealth(Flag(config.Health.Enabled), Text(config.Health.Url), Duration(config.Health.Interval));
        logger.LogEffectiveLimits(config.RateLimit.PermitsPerSecond, config.RateLimit.Burst, Duration(config.Cache.PlaintextTtl), Duration(config.Cache.TransitKeyTtl), config.Cache.TransitKeyCapacity, Duration(config.ReconcileInterval));
        logger.LogEffectiveLocalization(Text(config.Localization.Culture), Flag(config.Localization.LocalizeProtocolMessages));
    }

    // The names of the match criteria a rule uses; their values (fingerprints, a password hash) are not logged.
    private static IEnumerable<string> Criteria(ClientRuleConfiguration r)
    {
        (string Name, string? Value)[] criteria =
        [
            (nameof(r.SubjectCommonName), r.SubjectCommonName),
            (nameof(r.SanDns), r.SanDns),
            (nameof(r.SanUri), r.SanUri),
            (nameof(r.SanEmail), r.SanEmail),
            (nameof(r.Issuer), r.Issuer),
            (nameof(r.CertificateSha256), r.CertificateSha256),
            (nameof(r.SpkiSha256), r.SpkiSha256),
            (nameof(r.CredentialUsername), r.CredentialUsername),
        ];
        return criteria.Where(c => !string.IsNullOrEmpty(c.Value)).Select(c => c.Name);
    }

    private static string Permissions(List<string> names) => names.Count == 0 ? nameof(KeysGateway.Core.Security.GatewayPermissions.DatabaseClient) : List(names);

    private static string List(IEnumerable<string> items)
    {
        string joined = string.Join(", ", items);
        return joined.Length == 0 ? None : joined;
    }

    private static string Text(string? value) => string.IsNullOrWhiteSpace(value) ? None : value;

    private static string Flag(bool value) => value ? "true" : "false";

    private static string Duration(TimeSpan value) => value.ToString("c", CultureInfo.InvariantCulture);
}
