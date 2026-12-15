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
    /// <summary>
    /// Checks a backend without opening or contacting anything: required settings, types, production rules, the Azure
    /// credential settings and the development key. <see cref="BuildAsync"/> assumes that this found no problem.
    /// </summary>
    /// <param name="name">The backend name.</param>
    /// <param name="backend">The backend configuration.</param>
    /// <param name="production">Whether the gateway runs in Production mode.</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="errors">Receives the problems.</param>
    public static void Validate(string name, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors)
    {
        string where = "Backends:" + name;
        if (backend.Store.Type == "AzureKeyVaultSecrets" || backend.Protector.Type == "AzureKeyVaultKey")
        {
            AzureCredentialConfiguration c = backend.AzureCredential;
            if (production && !AzureCredentialFactory.IsProductionAllowed(c.Kind))
            {
                errors.Add(ServerMessages.ConfigAzureCredentialDevelopmentOnly.Filled(where, c.Kind));
            }

            try
            {
                _ = AzureCredentialFactory.Create(c.Kind, c.ClientId, c.TenantId, c.CertificatePath);
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException)
            {
                errors.Add(ServerMessages.ConfigProblem.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.AzureCredential)), ex.Message));
            }

            CheckAzureCertificateFile(name, backend, errors, warnings: null);
        }

        ValidateStore(where, backend.Store, production, errors);
        ValidateProtector(where, backend.Protector, production, environment, errors);
    }

    /// <summary>
    /// Checks the certificate file (with its private key) of a <c>ClientCertificate</c> Azure credential as pepper files
    /// are checked: readable, not empty, not too large, and on Linux and macOS not open to the group or others (a warning).
    /// Does nothing for other credential kinds and backends.
    /// </summary>
    /// <param name="name">The backend name.</param>
    /// <param name="backend">The backend configuration.</param>
    /// <param name="errors">Receives the problems.</param>
    /// <param name="warnings">Receives the exposure warning, or <see langword="null"/> to skip it (validation only).</param>
    public static void CheckAzureCertificateFile(string name, BackendConfiguration backend, List<string> errors, List<string>? warnings)
    {
        AzureCredentialConfiguration c = backend.AzureCredential;
        if ((backend.Store.Type != "AzureKeyVaultSecrets" && backend.Protector.Type != "AzureKeyVaultKey")
            || !string.Equals(c.Kind?.Trim(), AzureCredentialKinds.ClientCertificate, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(c.CertificatePath))
        {
            return;
        }

        string setting = GatewayComposer.Setting(GatewayComposer.Setting("Backends:" + name, nameof(BackendConfiguration.AzureCredential)), nameof(AzureCredentialConfiguration.CertificatePath));
        if (!SecretFiles.CheckPrivateFile(c.CertificatePath, out string? problem, out bool exposed, out string? ownerWarning))
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(setting, problem ?? string.Empty));
            return;
        }

        if (exposed && warnings is not null)
        {
            warnings.Add(ServerMessages.ConfigProblem.Filled(setting, ServerMessages.CertificateKeyFileReadableByOthers.Filled(c.CertificatePath)));
        }

        if (ownerWarning is not null && warnings is not null)
        {
            warnings.Add(ServerMessages.ConfigProblem.Filled(setting, ownerWarning));
        }
    }

    public static async Task<(IMaterialStore? Store, IKeyProtector? Protector)> BuildAsync(
        string name, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors, List<IDisposable> disposables, List<SqliteMaterialBackup> backups, ILoggerFactory loggers, ISet<string>? retryable, CancellationToken ct)
    {
        string where = "Backends:" + name;
        TokenCredential? azureCredential = null;
        TokenCredential AzureCredential()
        {
            // Validate refused a credential kind that Production does not allow; the credential choice is logged here.
            AzureCredentialConfiguration c = backend.AzureCredential;
            return azureCredential ??= AzureCredentialFactory.Create(c.Kind, c.ClientId, c.TenantId, c.CertificatePath, loggers.CreateLogger(typeof(AzureCredentialFactory)));
        }

        IMaterialStore? store = null;
        try
        {
            store = backend.Store.Type == "SqliteMaterial"
                ? await BuildSqliteMaterialAsync(where, backend.Store, backups, loggers, ct).ConfigureAwait(false)
                : BuildStore(backend, AzureCredential, loggers);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException or IOException or UnauthorizedAccessException)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), ex.Message));
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or StorageUnavailableException)
        {
            // A corrupt material.db is a start-up error with a clear message, not a crash with a stack trace.
            GatewayComposer.AddStoreOpenProblem(GatewayComposer.Setting(where, nameof(BackendConfiguration.Store)), ex, errors, retryable);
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
            protector = BuildProtector(where, backend, environment, errors, AzureCredential, loggers);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException)
        {
            errors.Add(ServerMessages.ConfigProblem.Filled(GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector)), ex.Message));
        }

        if (protector is IDisposable disposableProtector)
        {
            disposables.Add(disposableProtector);
        }

        return (store, protector);
    }

    // The settings of a SqliteMaterial store that need no file: the first problem is reported.
    private static void ValidateSqliteMaterial(string where, MaterialStoreConfiguration s, bool production, List<string> errors)
    {
        string setting = GatewayComposer.Setting(where, nameof(BackendConfiguration.Store));
        if (!s.AcknowledgeSingleCopy)
        {
            errors.Add(ServerMessages.ConfigSingleCopyNotAcknowledged.Filled(setting, nameof(s.AcknowledgeSingleCopy)));
            return;
        }

        if (string.IsNullOrWhiteSpace(s.Path))
        {
            errors.Add(ServerMessages.ConfigOptionRequired.Filled(setting, nameof(s.Path)));
            return;
        }

        // The database directory must exist. The backup directory itself is created by the backup service, so its parent must exist.
        GatewayComposer.CheckParentDirectory(GatewayComposer.Setting(setting, nameof(s.Path)), s.Path, errors);
        if (!string.IsNullOrWhiteSpace(s.BackupDirectory))
        {
            GatewayComposer.CheckParentDirectory(GatewayComposer.Setting(setting, nameof(s.BackupDirectory)), System.IO.Path.TrimEndingDirectorySeparator(s.BackupDirectory), errors);
        }

        string? backupDir = string.IsNullOrWhiteSpace(s.BackupDirectory) ? null : System.IO.Path.GetFullPath(s.BackupDirectory);
        string dbDir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(s.Path)) ?? string.Empty;
        if (production && backupDir is null)
        {
            errors.Add(ServerMessages.ConfigBackupDirectoryRequired.Filled(setting, nameof(s.BackupDirectory)));
            return;
        }

        if (backupDir is not null && string.Equals(backupDir.TrimEnd('/', '\\'), dbDir.TrimEnd('/', '\\'), StringComparison.OrdinalIgnoreCase))
        {
            errors.Add(ServerMessages.ConfigBackupDirectoryIsDatabaseDirectory.Filled(setting, nameof(s.BackupDirectory)));
            return;
        }

        if (s.BackupRetention < 1 || s.BackupInterval < TimeSpan.FromMinutes(1))
        {
            errors.Add(ServerMessages.ConfigInvalidBackupSchedule.Filled(setting, nameof(s.BackupRetention), nameof(s.BackupInterval)));
        }
    }

    private static async Task<IMaterialStore?> BuildSqliteMaterialAsync(string where, MaterialStoreConfiguration s, List<SqliteMaterialBackup> backups, ILoggerFactory loggers, CancellationToken ct)
    {
        // Without its trailing separator, as Path.GetDirectoryName gives the folder of each backup file.
        string? backupDir = string.IsNullOrWhiteSpace(s.BackupDirectory) ? null : System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(s.BackupDirectory));
        SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = s.Path!, Logger = loggers.CreateLogger<SqliteMaterialStore>() }, ct).ConfigureAwait(false);
        if (backupDir is not null)
        {
            backups.Add(new SqliteMaterialBackup(where["Backends:".Length..], store, backupDir, s.BackupInterval, s.BackupRetention));
        }

        return store;
    }

    private static void ValidateStore(string where, MaterialStoreConfiguration s, bool production, List<string> errors)
    {
        string setting = GatewayComposer.Setting(where, nameof(BackendConfiguration.Store));
        switch (s.Type)
        {
            case "InMemory":
                if (production)
                {
                    errors.Add(ServerMessages.ConfigInMemoryMaterialStore.Filled(where));
                }

                break;
            case "AwsSecretsManager":
                if (string.IsNullOrWhiteSpace(s.Region))
                {
                    errors.Add(ServerMessages.ConfigOptionRequired.Filled(setting, nameof(s.Region)));
                }

                break;
            case "AzureKeyVaultSecrets":
                if (!Uri.TryCreate(s.VaultUri, UriKind.Absolute, out Uri? vault) || vault.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add(ServerMessages.ConfigVaultUriNotHttps.Filled(setting, nameof(s.VaultUri)));
                }

                break;
            case "SqliteMaterial":
                ValidateSqliteMaterial(where, s, production, errors);
                break;
            default:
                errors.Add(ServerMessages.ConfigUnknownType.Filled(setting, s.Type));
                break;
        }
    }

    private static IMaterialStore BuildStore(BackendConfiguration backend, Func<TokenCredential> azureCredential, ILoggerFactory loggers)
    {
        MaterialStoreConfiguration s = backend.Store;
        switch (s.Type)
        {
            case "InMemory":
                return new InMemoryMaterialStore { Logger = loggers.CreateLogger<InMemoryMaterialStore>() };
            case "AwsSecretsManager":
                return new AwsSecretsManagerMaterialStore(new AwsSecretsManagerStoreOptions
                {
                    Region = s.Region!,
                    Prefix = s.Prefix ?? "keysgateway",
                    KmsKeyId = s.KmsKeyId,
                    Logger = loggers.CreateLogger<AwsSecretsManagerMaterialStore>(),
                });
            default: // AzureKeyVaultSecrets: the others are refused by Validate
                return new AzureKeyVaultSecretsMaterialStore(
                    new AzureKeyVaultSecretsStoreOptions { VaultUri = new Uri(s.VaultUri!), Prefix = s.Prefix ?? "kg", Logger = loggers.CreateLogger<AzureKeyVaultSecretsMaterialStore>() },
                    azureCredential());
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

    private static void ValidateProtector(string where, ProtectorConfiguration p, bool production, Func<string, string?> environment, List<string> errors)
    {
        string setting = GatewayComposer.Setting(where, nameof(BackendConfiguration.Protector));
        switch (p.Type)
        {
            case "Development":
                if (production)
                {
                    errors.Add(ServerMessages.ConfigDevelopmentProtectorRefused.Filled(where));
                }

                using (DevelopmentKeyProtector? development = BuildDevelopmentProtector(where, p.DevelopmentKeyEnvironmentVariable, environment, errors, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance))
                {
                    if (production && development is not null && !development.Capabilities.IsProductionGrade)
                    {
                        errors.Add(ServerMessages.ConfigProtectorNotProductionGrade.Filled(where, development.Capabilities.ProviderName));
                    }
                }

                break;
            case "AwsKms":
                if (string.IsNullOrWhiteSpace(p.Region) || string.IsNullOrWhiteSpace(p.KeyId))
                {
                    errors.Add(ServerMessages.ConfigTwoOptionsRequired.Filled(setting, nameof(p.Region), nameof(p.KeyId)));
                }
                else if (p.AllowedKeyArns.Any(a => !a.StartsWith("arn:", StringComparison.Ordinal) || !a.Contains(":key/", StringComparison.Ordinal)))
                {
                    errors.Add(ServerMessages.ConfigKeyArnsNotFull.Filled(setting, nameof(p.AllowedKeyArns)));
                }

                break;
            case "AzureKeyVaultKey":
                if (!Uri.TryCreate(p.KeyId, UriKind.Absolute, out Uri? keyId) || keyId.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add(ServerMessages.ConfigKeyIdNotKeyVaultUri.Filled(setting, nameof(p.KeyId)));
                }

                break;
            default:
                errors.Add(ServerMessages.ConfigUnknownType.Filled(setting, p.Type));
                break;
        }
    }

    private static IKeyProtector? BuildProtector(
        string where, BackendConfiguration backend, Func<string, string?> environment, List<string> errors, Func<TokenCredential> azureCredential, ILoggerFactory loggers)
    {
        ProtectorConfiguration p = backend.Protector;
        switch (p.Type)
        {
            case "Development":
                return BuildDevelopmentProtector(where, p.DevelopmentKeyEnvironmentVariable, environment, errors, loggers.CreateLogger<DevelopmentKeyProtector>());
            case "AwsKms":
                return new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = p.Region!, KeyId = p.KeyId!, AllowedKeyArns = [.. p.AllowedKeyArns], Logger = loggers.CreateLogger<AwsKmsKeyProtector>() });
            default: // AzureKeyVaultKey: the others are refused by Validate
                return new AzureKeyVaultKeyProtector(
                    new AzureKeyVaultKeyProtectorOptions { KeyId = new Uri(p.KeyId!), Algorithm = p.Algorithm ?? "RSA-OAEP-256", Logger = loggers.CreateLogger<AzureKeyVaultKeyProtector>() },
                    azureCredential());
        }
    }
}
