using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Secrets;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// Settings of the opt-in tests against real Azure Key Vault. The store tests run when KEYSGATEWAY_AZURE_IT_VAULT_URI
/// (a vault for test secrets, without purge protection, that nothing else uses) is set; the key tests run when
/// KEYSGATEWAY_AZURE_IT_KEY_ID (the versionless identifier of an RSA test key with wrapKey and unwrapKey, in a vault
/// with purge protection) is set. KEYSGATEWAY_AZURE_IT_CREDENTIAL selects the credential kind (default AzureCli, that
/// is, the identity of <c>az login</c>). Tests that disable, delete or rotate the key (and undo what can be undone) also
/// need KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES=1.
/// </summary>
internal static class AzureLive
{
    /// <summary>The collection of the tests that use the test key, so that changing its state never overlaps another test.</summary>
    public const string KeyCollection = "Live Azure test key";

    /// <summary>The name prefix of the test secrets.</summary>
    public const string Prefix = "kgit";

    public static Uri? VaultUri { get; } = UriFromEnvironment("KEYSGATEWAY_AZURE_IT_VAULT_URI");

    public static Uri? KeyId { get; } = UriFromEnvironment("KEYSGATEWAY_AZURE_IT_KEY_ID");

    public static bool AllowsKeyStateChanges { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES") == "1";

    /// <summary>Gets why the live store tests are skipped, or null when they are configured.</summary>
    public static string? StoreSkipReason => VaultUri is null
        ? "Not executed: set KEYSGATEWAY_AZURE_IT_VAULT_URI to a test vault to run against real Key Vault (creates and purges secrets under the prefix \"kgit\")."
        : null;

    /// <summary>Gets why the live key tests are skipped, or null when they are configured.</summary>
    public static string? KeySkipReason => KeyId is null
        ? "Not executed: set KEYSGATEWAY_AZURE_IT_KEY_ID to the versionless identifier of a test key to run against real Key Vault."
        : null;

    /// <summary>Gets the credential of the tests.</summary>
    public static TokenCredential Credential { get; } = AzureCredentialFactory.Create(
        Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_IT_CREDENTIAL") is { Length: > 0 } kind ? kind : AzureCredentialKinds.AzureCli);

    /// <summary>Gets the test key's name.</summary>
    public static string KeyName => new KeyVaultKeyIdentifier(KeyId!).Name;

    /// <summary>Creates a key client for test administration (key state changes) of the test key's vault.</summary>
    /// <returns>The client.</returns>
    public static KeyClient Keys() => new(new KeyVaultKeyIdentifier(KeyId!).VaultUri, Credential);

    /// <summary>Creates a secret client for inspecting the test secrets vault.</summary>
    /// <returns>The client.</returns>
    public static SecretClient Secrets() => new(VaultUri!, Credential);

    /// <summary>Creates a protector for the test key, as the server would.</summary>
    /// <returns>The protector.</returns>
    public static AzureKeyVaultKeyProtector Protector()
        => new(new AzureKeyVaultKeyProtectorOptions { KeyId = KeyId!, OperationTimeout = TimeSpan.FromSeconds(30) }, Credential);

    private static Uri? UriFromEnvironment(string variable)
        => Uri.TryCreate(Environment.GetEnvironmentVariable(variable), UriKind.Absolute, out Uri? uri) ? uri : null;
}
