using Azure.Core;

using KeysGateway.Backends.Aws;
using KeysGateway.Backends.Azure;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Protection;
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
        string name, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors, List<IDisposable> disposables, List<SqliteMaterialBackup> backups, CancellationToken ct)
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
                    errors.Add($"{where}: the Azure credential kind '{c.Kind}' is for development only; use ManagedIdentity, WorkloadIdentity or ClientCertificate.");
                }

                azureCredential = AzureCredentialFactory.Create(c.Kind, c.ClientId, c.TenantId, c.CertificatePath);
            }

            return azureCredential;
        }

        IMaterialStore? store = null;
        try
        {
            store = backend.Store.Type == "SqliteMaterial"
                ? await BuildSqliteMaterialAsync(where, backend.Store, production, errors, backups, ct).ConfigureAwait(false)
                : BuildStore(where, backend, production, errors, AzureCredential);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException or IOException or UnauthorizedAccessException)
        {
            errors.Add($"{where}:Store: {ex.Message}");
        }

        if (store is IDisposable disposableStore)
        {
            disposables.Add(disposableStore);
        }

        if (store is not null && backend.Store.CacheCapacity > 0)
        {
            store = new CachingMaterialStore(store, backend.Store.CacheCapacity);
        }

        IKeyProtector? protector = null;
        try
        {
            protector = BuildProtector(where, backend, production, environment, errors, AzureCredential);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or UriFormatException)
        {
            errors.Add($"{where}:Protector: {ex.Message}");
        }

        if (protector is IDisposable disposableProtector)
        {
            disposables.Add(disposableProtector);
        }

        if (production && protector is not null && !protector.Capabilities.IsProductionGrade)
        {
            errors.Add($"{where}: the protector '{protector.Capabilities.ProviderName}' is not production grade.");
        }

        return (store, protector);
    }

    private static async Task<IMaterialStore?> BuildSqliteMaterialAsync(
        string where, MaterialStoreConfiguration s, bool production, List<string> errors, List<SqliteMaterialBackup> backups, CancellationToken ct)
    {
        if (!s.AcknowledgeSingleCopy)
        {
            errors.Add($"{where}:Store: SqliteMaterial keeps the only copy of the key material; set AcknowledgeSingleCopy to true to confirm.");
            return null;
        }

        if (string.IsNullOrWhiteSpace(s.Path))
        {
            errors.Add($"{where}:Store: Path is required.");
            return null;
        }

        string? backupDir = string.IsNullOrWhiteSpace(s.BackupDirectory) ? null : System.IO.Path.GetFullPath(s.BackupDirectory);
        string dbDir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(s.Path)) ?? string.Empty;
        if (production && backupDir is null)
        {
            errors.Add($"{where}:Store: BackupDirectory is required for SqliteMaterial in Production mode.");
            return null;
        }

        if (backupDir is not null && string.Equals(backupDir.TrimEnd('/', '\\'), dbDir.TrimEnd('/', '\\'), StringComparison.OrdinalIgnoreCase))
        {
            errors.Add($"{where}:Store: BackupDirectory must not be the database's own directory.");
            return null;
        }

        if (s.BackupRetention < 1 || s.BackupInterval < TimeSpan.FromMinutes(1))
        {
            errors.Add($"{where}:Store: BackupRetention must be at least 1 and BackupInterval at least one minute.");
            return null;
        }

        SqliteMaterialStore store = await SqliteMaterialStore.OpenAsync(new SqliteMetadataStoreOptions { Path = s.Path }, ct).ConfigureAwait(false);
        if (backupDir is not null)
        {
            backups.Add(new SqliteMaterialBackup(where["Backends:".Length..], store, backupDir, s.BackupInterval, s.BackupRetention));
        }

        return store;
    }

    private static IMaterialStore? BuildStore(string where, BackendConfiguration backend, bool production, List<string> errors, Func<TokenCredential> azureCredential)
    {
        MaterialStoreConfiguration s = backend.Store;
        switch (s.Type)
        {
            case "InMemory":
                if (production)
                {
                    errors.Add($"{where}: the InMemory material store is for development only.");
                }

                return new InMemoryMaterialStore();
            case "AwsSecretsManager":
                if (string.IsNullOrWhiteSpace(s.Region))
                {
                    errors.Add($"{where}:Store: Region is required.");
                    return null;
                }

                return new AwsSecretsManagerMaterialStore(new AwsSecretsManagerStoreOptions
                {
                    Region = s.Region,
                    Prefix = s.Prefix ?? "keysgateway",
                    KmsKeyId = s.KmsKeyId,
                });
            case "AzureKeyVaultSecrets":
                if (!Uri.TryCreate(s.VaultUri, UriKind.Absolute, out Uri? vault) || vault.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add($"{where}:Store: VaultUri must be an https URI.");
                    return null;
                }

                return new AzureKeyVaultSecretsMaterialStore(new AzureKeyVaultSecretsStoreOptions { VaultUri = vault, Prefix = s.Prefix ?? "kg" }, azureCredential());
            default:
                errors.Add($"{where}:Store: unknown type '{s.Type}'.");
                return null;
        }
    }

    // Without DevelopmentKeyEnvironmentVariable the key is random and lives only as long as the process (tests and
    // throw-away runs). A variable that is named but unset or malformed is an error, not a silent random key: the
    // stored material would become unreadable at the next restart.
    private static DevelopmentKeyProtector? BuildDevelopmentProtector(string where, string? variable, Func<string, string?> environment, List<string> errors)
    {
        if (string.IsNullOrEmpty(variable))
        {
            return new DevelopmentKeyProtector();
        }

        string? b64 = environment(variable);
        if (string.IsNullOrEmpty(b64))
        {
            errors.Add($"{where}:Protector: the development key environment variable '{variable}' is not set.");
            return null;
        }

        byte[] key = new byte[(b64.Length * 3 / 4) + 3];
        try
        {
            if (!Convert.TryFromBase64String(b64, key, out int length) || length != 32)
            {
                errors.Add($"{where}:Protector: the development key in '{variable}' must be 32 bytes, base64-encoded.");
                return null;
            }

            return new DevelopmentKeyProtector(KeyMaterial.CopyFrom(key.AsSpan(0, length)), "dev-" + variable); // takes ownership
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static IKeyProtector? BuildProtector(
        string where, BackendConfiguration backend, bool production, Func<string, string?> environment, List<string> errors, Func<TokenCredential> azureCredential)
    {
        ProtectorConfiguration p = backend.Protector;
        switch (p.Type)
        {
            case "Development":
                if (production)
                {
                    errors.Add($"{where}: the Development protector is not production grade and is refused in Production mode.");
                }

                return BuildDevelopmentProtector(where, p.DevelopmentKeyEnvironmentVariable, environment, errors);
            case "AwsKms":
                if (string.IsNullOrWhiteSpace(p.Region) || string.IsNullOrWhiteSpace(p.KeyId))
                {
                    errors.Add($"{where}:Protector: Region and KeyId are required.");
                    return null;
                }

                if (p.AllowedKeyArns.Any(a => !a.StartsWith("arn:", StringComparison.Ordinal) || !a.Contains(":key/", StringComparison.Ordinal)))
                {
                    errors.Add($"{where}:Protector: AllowedKeyArns must contain full KMS key ARNs (arn:...:key/...), not aliases or key ids.");
                    return null;
                }

                return new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = p.Region, KeyId = p.KeyId, AllowedKeyArns = [.. p.AllowedKeyArns] });
            case "AzureKeyVaultKey":
                if (!Uri.TryCreate(p.KeyId, UriKind.Absolute, out Uri? keyId) || keyId.Scheme != Uri.UriSchemeHttps)
                {
                    errors.Add($"{where}:Protector: KeyId must be the https URI of a Key Vault key.");
                    return null;
                }

                return new AzureKeyVaultKeyProtector(
                    new AzureKeyVaultKeyProtectorOptions { KeyId = keyId, Algorithm = p.Algorithm ?? "RSA-OAEP-256" },
                    azureCredential());
            default:
                errors.Add($"{where}:Protector: unknown type '{p.Type}'.");
                return null;
        }
    }
}
