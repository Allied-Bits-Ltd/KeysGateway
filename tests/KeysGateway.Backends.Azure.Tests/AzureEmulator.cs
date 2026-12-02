using System.Security.Cryptography.X509Certificates;

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Security.KeyVault.Secrets;

using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// Connection to a Key Vault emulator (Lowkey Vault) for the emulator-backed tests. Set
/// KEYSGATEWAY_AZURE_EMULATOR_VAULT_URI and KEYSGATEWAY_AZURE_EMULATOR_CA (see interop/emulators/run-emulators.sh);
/// without them the tests are skipped.
/// </summary>
/// <remarks>
/// The emulator's TLS certificate is issued by a throw-away test CA. The clients trust exactly that CA and still require
/// a matching host name; certificate validation is never disabled. The emulator accepts any bearer token, and its
/// authentication challenge names a different resource than the vault host, so challenge resource verification is
/// turned off for these test clients only.
/// </remarks>
internal static class AzureEmulator
{
    /// <summary>Gets the purgeable vault used for secrets.</summary>
    public static Uri? VaultUri { get; } = UriFromEnvironment("KEYSGATEWAY_AZURE_EMULATOR_VAULT_URI");

    /// <summary>Gets the purge-protected vault used for key-encryption keys.</summary>
    public static Uri? KeyVaultUri { get; } = UriFromEnvironment("KEYSGATEWAY_AZURE_EMULATOR_KEY_VAULT_URI");

    public static string? CaPath { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_EMULATOR_CA");

    /// <summary>
    /// Gets why the emulator tests are skipped, or null when the emulator is configured. With
    /// KEYSGATEWAY_REQUIRE_EMULATORS=1 (CI) a missing emulator fails the tests instead of skipping them.
    /// </summary>
    public static string? SkipReason => VaultUri is not null && KeyVaultUri is not null && !string.IsNullOrWhiteSpace(CaPath)
        ? null
        : EmulatorRequirement.Missing("set KEYSGATEWAY_AZURE_EMULATOR_VAULT_URI, KEYSGATEWAY_AZURE_EMULATOR_KEY_VAULT_URI and KEYSGATEWAY_AZURE_EMULATOR_CA to a Key Vault emulator (interop/emulators/run-emulators.sh).");

    public static TokenCredential Credential { get; } = new EmulatorCredential();

    public static SecretClient Secrets(HttpClientTransport? transport = null)
        => new(VaultUri!, Credential, new SecretClientOptions { Transport = transport ?? DefaultTransport.Value, DisableChallengeResourceVerification = true, Retry = { MaxRetries = 0 } });

    public static KeyClient Keys()
        => new(KeyVaultUri!, Credential, new KeyClientOptions { Transport = DefaultTransport.Value, DisableChallengeResourceVerification = true, Retry = { MaxRetries = 0 } });

    public static CryptographyClient Crypto(Uri keyId)
        => new(keyId, Credential, new CryptographyClientOptions { Transport = DefaultTransport.Value, DisableChallengeResourceVerification = true, Retry = { MaxRetries = 0 } });

    /// <summary>
    /// Creates a transport that trusts only <paramref name="ca"/> as root. The platform still validates the chain, the
    /// validity period and the host name; only the trusted root is replaced (no custom validation callback).
    /// </summary>
    public static HttpClientTransport CreateTransport(X509Certificate2 ca)
    {
        X509ChainPolicy policy = new()
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(ca);
        SocketsHttpHandler? handler = new() { SslOptions = { CertificateChainPolicy = policy } };
        try
        {
            HttpClientTransport transport = new(handler);
            handler = null; // the transport owns it now
            return transport;
        }
        finally
        {
            handler?.Dispose();
        }
    }

    private static Uri? UriFromEnvironment(string variable)
        => Uri.TryCreate(Environment.GetEnvironmentVariable(variable), UriKind.Absolute, out Uri? uri) ? uri : null;

    private static readonly Lazy<HttpClientTransport> DefaultTransport = new(() => CreateTransport(X509Certificate2.CreateFromPem(File.ReadAllText(CaPath!))));

    /// <summary>A placeholder token for the emulator, which accepts any bearer token. Not a credential.</summary>
    private sealed class EmulatorCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => new("emulator", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
