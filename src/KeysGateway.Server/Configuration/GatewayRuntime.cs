using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite;
using KeysGateway.Vault;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// The runtime objects built from a validated configuration.
/// </summary>
/// <param name="Registry">The namespace registry.</param>
/// <param name="Kmip">The KMIP listener options, or <see langword="null"/> if disabled.</param>
/// <param name="Vault">The Vault API options, or <see langword="null"/> if disabled.</param>
/// <param name="VaultCertificate">The Vault TLS certificate, or <see langword="null"/> for plain HTTP (development only).</param>
/// <param name="Disposables">Objects to dispose at shutdown.</param>
/// <param name="Warnings">Non-fatal start-up problems to log.</param>
/// <param name="Backups">Scheduled backups of SQLite material stores.</param>
/// <param name="MetadataStores">The metadata stores by configuration name (for the admin commands).</param>
/// <param name="MaterialStores">The material stores by backend name (for the admin commands).</param>
/// <param name="RateLimiter">The per-principal rate limit, or <see langword="null"/> if disabled.</param>
/// <param name="PlaintextCache">The plaintext cache, or <see langword="null"/> if disabled.</param>
/// <param name="TransitKeyCache">The cache of unwrapped Transit key versions, or <see langword="null"/> if disabled.</param>
internal sealed record GatewayRuntime(
    NamespaceRegistry Registry,
    KmipServerOptions? Kmip,
    VaultApiOptions? Vault,
    X509Certificate2? VaultCertificate,
    IReadOnlyList<IDisposable> Disposables,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<SqliteMaterialBackup> Backups,
    IReadOnlyDictionary<string, IMetadataStore> MetadataStores,
    IReadOnlyDictionary<string, IMaterialStore> MaterialStores,
    KeysGateway.Core.Diagnostics.PrincipalRateLimiter? RateLimiter,
    KeysGateway.Core.Storage.PlaintextCache? PlaintextCache,
    KeysGateway.Core.Transit.TransitKeyCache? TransitKeyCache);
