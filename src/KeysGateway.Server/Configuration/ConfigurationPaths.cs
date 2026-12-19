using KeysGateway.Licensing;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Resolves the relative file and directory settings of a bound configuration against a base directory (the host content
/// root), so they do not depend on the process's current directory, which for a Windows service is <c>System32</c>.
/// </summary>
internal static class ConfigurationPaths
{
    /// <summary>Rewrites every relative path setting in <paramref name="config"/> to an absolute path under <paramref name="baseDirectory"/>.</summary>
    /// <param name="config">The bound configuration, changed in place.</param>
    /// <param name="baseDirectory">The directory relative paths are resolved against.</param>
    public static void Resolve(GatewayConfiguration config, string baseDirectory)
    {
        foreach (MetadataStoreConfiguration store in config.MetadataStores.Values)
        {
            store.Path = Resolve(store.Path, baseDirectory);
        }

        foreach (BackendConfiguration backend in config.Backends.Values)
        {
            backend.Store.Path = Resolve(backend.Store.Path, baseDirectory);
            backend.Store.BackupDirectory = Resolve(backend.Store.BackupDirectory, baseDirectory);
            backend.AzureCredential.CertificatePath = Resolve(backend.AzureCredential.CertificatePath, baseDirectory);
        }

        config.Kmip.CertificatePath = Resolve(config.Kmip.CertificatePath, baseDirectory);
        config.Kmip.CertificateKeyPath = Resolve(config.Kmip.CertificateKeyPath, baseDirectory);
        for (int i = 0; i < config.Kmip.TrustedClientCaPaths.Count; i++)
        {
            config.Kmip.TrustedClientCaPaths[i] = Resolve(config.Kmip.TrustedClientCaPaths[i], baseDirectory)!;
        }

        config.Vault.CertificatePath = Resolve(config.Vault.CertificatePath, baseDirectory);
        config.Vault.CertificateKeyPath = Resolve(config.Vault.CertificateKeyPath, baseDirectory);
        config.Vault.TokenPepperFile = Resolve(config.Vault.TokenPepperFile, baseDirectory);
        config.Kmip.CredentialPepperFile = Resolve(config.Kmip.CredentialPepperFile, baseDirectory);

        // A licence setting never stops the gateway: a value that is not a valid path stays as it is, and the licence
        // check reports it.
        if (!string.IsNullOrWhiteSpace(config.License.KeyFile) && LicenseKeyFile.TryResolvePath(baseDirectory, config.License.KeyFile, out string? keyFile, out _))
        {
            config.License.KeyFile = keyFile;
        }
    }

    private static string? Resolve(string? path, string baseDirectory) =>
        string.IsNullOrEmpty(path) || Path.IsPathRooted(path) ? path : Path.GetFullPath(path, baseDirectory);
}
