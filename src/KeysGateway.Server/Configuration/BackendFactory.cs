using Azure.Core;

using KeysGateway.Backends.Aws;
using KeysGateway.Backends.Azure;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Protection;
using KeysGateway.Server.Translations;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite;

// Created stores and protectors are registered in the disposables list and disposed at shutdown.
#pragma warning disable CA2000

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Builds the material store and key protector of a backend from configuration.
/// </summary>
internal static class BackendFactory
{
    public static async Task<(IMaterialStore? Store, IKeyProtector? Protector)> BuildAsync(
        string name, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors, List<IDisposable> disposables, List<SqliteMaterialBackup> backups, ILoggerFactory loggers, CancellationToken ct)
    {
        string where = "Backends:" + name;
        TokenCredential? azureCredential = null;
        TokenCredential AzureCredential()
        {
            if (azureCredential is null)
            {
                AzureCredentialConfiguration c = backend.AzureCredential;
                if (production && !AzureCredentialFactory.IsProductionAllowed(c.Kind))
                {
                    errors.Add(ServerMessages.ConfigAzureCredentialDevelopmentOnly.Filled(where, c.Kind));
                }

                azureCredential = AzureCredentialFactory.Create(c.Kind, c.ClientId, c.TenantId, c.CertificatePath, loggers.CreateLogger(typeof(AzureCredentialFactory)));
            }

            return azureCredential;
        }

        IMaterialStore? store = null;
        try
        {
            store = backend.Store.Type == "SqliteMaterial"
                ? await BuildSqliteMaterialAsync(where, backend.Store, production, errors, backups, loggers, ct).ConfigureAwait(false)
                : BuildStore(where, backend, production, errors, AzureCredential, loggers);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException or IOException or UnauthorizedAccessException)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), ex.Message));
        }

        if (store is IDisposable disposableStore)
        {
            disposables.Add(disposableStore);
        }

        if (store is not null && backend.Store.CacheCapacity > 0)
        {
            store = new CachingMaterialStore(store, backend.Store.CacheCapacity) { Logger = loggers.CreateLogger<CachingMaterialStore>() };
        }

        IKeyProtector? protector = null;
        try
        {
            protector = BuildProtector(where, backend, production, environment, errors, AzureCredential, loggers);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), ex.Message));
        }

        if (protector is IDisposable disposableProtector)
        {
            disposables.Add(disposableProtector);
        }

        if (production && protector is not null && !protector.Capabilities.IsProductionGrade)
        {
            errors.Add(ServerMessages.ConfigProtectorNotProductionGrade.Filled(where, protector.Capabilities.ProviderName));
        }

        return (store, protector);
    }

    private static async Task<IMaterialStore?> BuildSqliteMaterialAsync(
        string where, MaterialStoreConfiguration s, bool production, List<string> errors, List<SqliteMaterialBackup> backups, ILoggerFactory loggers, CancellationToken ct)
    {
        if (!s.AcknowledgeSingleCopy)
        {
            errors.Add(ServerMessages.ConfigSingleCopyNotAcknowledged.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.AcknowledgeSingleCopy)));
            return null;
        }

        if (string.IsNullOrWhiteSpace(s.Path))
        {
            errors.Add(ServerMessages.ConfigOptionRequired.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.Path)));
            return null;
        }

        string? backupDir = string.IsNullOrWhiteSpace(s.BackupDirectory) ? null : System.IO.Path.GetFullPath(s.BackupDirectory);
        string dbDir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(s.Path)) ?? string.Empty;
        if (production && backupDir is null)
        {
            errors.Add(ServerMessages.ConfigBackupDirectoryRequired.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.BackupDirectory)));
            return null;
        }

        if (backupDir is not null && string.Equals(backupDir.TrimEnd('/', '\\'), dbDir.TrimEnd('/', '\\'), StringComparison.OrdinalIgnoreCase))
        {
            errors.Add(ServerMessages.ConfigBackupDirectoryIsDatabaseDirectory.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.BackupDirectory)));
            return null;
        }

        if (s.BackupRetention < 1 || s.BackupInterval < TimeSpan.FromMinutes(1))
        {
            errors.Add(ServerMessages.ConfigInvalidBackupSchedule.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.BackupRetention), nameof(s.BackupInterval)));
            return null;
        }

        SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = s.Path, Logger = loggers.CreateLogger<SqliteMaterialStore>() }, ct).ConfigureAwait(false);
        if (backupDir is not null)
        {
            backups.Add(new SqliteMaterialBackup(where["Backends:".Length..], store, backupDir, s.BackupInterval, s.BackupRetention));
        }

        return store;
    }

    private static IMaterialStore? BuildStore(
        string where, BackendConfiguration backend, bool production, List<string> errors, Func<TokenCredential> azureCredential, ILoggerFactory loggers)
    {
        MaterialStoreConfiguration s = backend.Store;
        switch (s.Type)
        {
            case "InMemory":
                if (production)
                {
                    errors.Add(ServerMessages.ConfigInMemoryMaterialStore.Filled(where));
                }

                return new InMemoryMaterialStore { Logger = loggers.CreateLogger<InMemoryMaterialStore>() };
            case "AwsSecretsManager":
                if (string.IsNullOrWhiteSpace(s.Region))
                {
                    errors.Add(ServerMessages.ConfigOptionRequired.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.Region)));
                    return null;
                }

                return new AwsSecretsManagerMaterialStore(new AwsSecretsManagerStoreOptions
                {
                    Region = s.Region,
                    Prefix = s.Prefix ?? "keysgateway",
                    KmsKeyId = s.KmsKeyId,
                    Logger = loggers.CreateLogger<AwsSecretsManagerMaterialStore>(),
                });
            case "AzureKeyVaultSecrets":
                if (!Uri.TryCreate(s.VaultUri, UriKind.Absolute, out Uri? vault) || vault.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add(ServerMessages.ConfigVaultUriNotHttps.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), nameof(s.VaultUri)));
                    return null;
                }

                return new AzureKeyVaultSecretsMaterialStore(new AzureKeyVaultSecretsStoreOptions { VaultUri = vault, Prefix = s.Prefix ?? "kg", Logger = loggers.CreateLogger<AzureKeyVaultSecretsMaterialStore>() }, azureCredential());
            default:
                errors.Add(ServerMessages.ConfigUnknownType.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), s.Type));
                return null;
        }
    }

    // Without DevelopmentKeyEnvironmentVariable the key is random and lives only as long as the process (tests and
    // throw-away runs). A variable that is named but unset or malformed is an error, not a silent random key: the
    // stored material would become unreadable at the next restart.
    private static DevelopmentKeyProtector? BuildDevelopmentProtector(string where, string? variable, Func<string, string?> environment, List<string> errors, ILogger logger)
    {
        if (string.IsNullOrEmpty(variable))
        {
            return new DevelopmentKeyProtector { Logger = logger };
        }

        string? b64 = environment(variable);
        if (string.IsNullOrEmpty(b64))
        {
            errors.Add(ServerMessages.ConfigDevelopmentKeyNotSet.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), variable));
            return null;
        }

        byte[] key = new byte[(b64.Length * 3 / 4) + 3];
        try
        {
            if (!Convert.TryFromBase64String(b64, key, out int length) || length != 32)
            {
                errors.Add(ServerMessages.ConfigDevelopmentKeyInvalid.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), variable));
                return null;
            }

            return new DevelopmentKeyProtector(KeyMaterial.CopyFrom(key.AsSpan(0, length)), "dev-" + variable) { Logger = logger }; // takes ownership
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static IKeyProtector? BuildProtector(
        string where, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors, Func<TokenCredential> azureCredential, ILoggerFactory loggers)
    {
        ProtectorConfiguration p = backend.Protector;
        switch (p.Type)
        {
            case "Development":
                if (production)
                {
                    errors.Add(ServerMessages.ConfigDevelopmentProtectorRefused.Filled(where));
                }

                return BuildDevelopmentProtector(where, p.DevelopmentKeyEnvironmentVariable, environment, errors, loggers.CreateLogger<DevelopmentKeyProtector>());
            case "AwsKms":
                if (string.IsNullOrWhiteSpace(p.Region) || string.IsNullOrWhiteSpace(p.KeyId))
                {
                    errors.Add(ServerMessages.ConfigTwoOptionsRequired.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), nameof(p.Region), nameof(p.KeyId)));
                    return null;
                }

                if (p.AllowedKeyArns.Any(a => !a.StartsWith("arn:", StringComparison.Ordinal) || !a.Contains(":key/", StringComparison.Ordinal)))
                {
                    errors.Add(ServerMessages.ConfigKeyArnsNotFull.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), nameof(p.AllowedKeyArns)));
                    return null;
                }

                return new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = p.Region, KeyId = p.KeyId, AllowedKeyArns = [.. p.AllowedKeyArns], Logger = loggers.CreateLogger<AwsKmsKeyProtector>() });
            case "AzureKeyVaultKey":
                if (!Uri.TryCreate(p.KeyId, UriKind.Absolute, out Uri? keyId) || keyId.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add(ServerMessages.ConfigKeyIdNotKeyVaultUri.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), nameof(p.KeyId)));
                    return null;
                }

                return new AzureKeyVaultKeyProtector(
                    new AzureKeyVaultKeyProtectorOptions { KeyId = keyId, Algorithm = p.Algorithm ?? "RSA-OAEP-256", Logger = loggers.CreateLogger<AzureKeyVaultKeyProtector>() },
                    azureCredential());
            default:
                errors.Add(ServerMessages.ConfigUnknownType.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), p.Type));
                return null;
        }
    }
}
