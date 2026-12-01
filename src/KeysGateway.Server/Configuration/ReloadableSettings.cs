using System.Security.Cryptography.X509Certificates;

using KeysGateway.Kmip.Hosting;
using KeysGateway.Vault;

namespace KeysGateway.Server.Configuration;

/// <summary>The settings that can change without a restart, built from a reloaded configuration.</summary>
/// <param name="Kmip">The KMIP access settings (certificate, client CAs, client rules), or <see langword="null"/> if KMIP is disabled.</param>
/// <param name="VaultTokens">The Vault tokens, or <see langword="null"/> if the Vault API is disabled.</param>
/// <param name="VaultCertificate">The Vault TLS certificate, or <see langword="null"/> for plain HTTP (development only).</param>
/// <param name="Disposables">Certificates to dispose when they are no longer used.</param>
internal sealed record ReloadableSettings(
    KmipServerOptions? Kmip,
    IReadOnlyList<VaultTokenEntry>? VaultTokens,
    X509Certificate2? VaultCertificate,
    IReadOnlyList<IDisposable> Disposables);
