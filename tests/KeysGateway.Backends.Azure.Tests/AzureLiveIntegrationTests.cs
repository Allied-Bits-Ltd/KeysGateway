using System.Security.Cryptography;

using Azure.Core;

using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// Opt-in tests against a real Key Vault. Skipped unless KEYSGATEWAY_AZURE_IT_VAULT_URI (secrets) and/or
/// KEYSGATEWAY_AZURE_IT_KEY_ID (an existing KEK) are set. They create only secrets under the prefix "kgit" in a
/// random namespace, never keys, and delete (and purge, where allowed) what they create.
/// KEYSGATEWAY_AZURE_IT_CREDENTIAL selects the credential kind (default: Default).
/// </summary>
public sealed class AzureLiveIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Live_secrets_store_round_trip()
    {
        string? vault = Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_IT_VAULT_URI");
        if (string.IsNullOrWhiteSpace(vault))
        {
            Assert.Skip("Not executed: set KEYSGATEWAY_AZURE_IT_VAULT_URI to run against a real Key Vault.");
        }

        AzureKeyVaultSecretsMaterialStore store = new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = new Uri(vault), Prefix = "kgit", OperationTimeout = TimeSpan.FromSeconds(30) },
            Credential());
        MaterialPartition partition = new(NamespaceId.Parse("it" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))));
        MaterialRecordId id = MaterialRecordId.New();
        byte[] payload = RandomNumberGenerator.GetBytes(64);
        try
        {
            await store.PutAsync(partition, id, new ProtectedRecord(1, payload), Ct);
            ProtectedRecord? got = await store.GetAsync(partition, id, Ct);
            Assert.Equal(payload, got!.Payload.ToArray());
        }
        finally
        {
            try
            {
                _ = await store.ScheduleDeletionAsync(partition, id, DeletionMode.Purge, Ct);
            }
            catch (StorageConflictException)
            {
                // Purge protection: the secret stays soft-deleted until the vault's retention ends.
            }
        }
    }

    [Fact]
    public async Task Live_key_protector_round_trip()
    {
        string? keyId = Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_IT_KEY_ID");
        if (string.IsNullOrWhiteSpace(keyId))
        {
            Assert.Skip("Not executed: set KEYSGATEWAY_AZURE_IT_KEY_ID to an existing Key Vault key to run against a real Key Vault.");
        }

        AzureKeyVaultKeyProtector protector = new(new AzureKeyVaultKeyProtectorOptions { KeyId = new Uri(keyId), OperationTimeout = TimeSpan.FromSeconds(30) }, Credential());
        ProtectionContext context = new(NamespaceId.Parse("it"), "live-test");
        byte[] dek = RandomNumberGenerator.GetBytes(32);

        WrappedKey wrapped = await protector.WrapAsync(dek, context, Ct);
        using KeyMaterial plain = await protector.UnwrapAsync(wrapped, context, Ct);

        Assert.True(plain.FixedTimeEquals(dek));
    }

    private static TokenCredential Credential()
        => AzureCredentialFactory.Create(Environment.GetEnvironmentVariable("KEYSGATEWAY_AZURE_IT_CREDENTIAL") ?? AzureCredentialKinds.Default);
}
