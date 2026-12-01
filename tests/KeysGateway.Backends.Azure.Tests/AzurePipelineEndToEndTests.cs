using System.Security.Cryptography;

using KeysGateway.Backends.Azure.Tests.Fakes;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// Runs the managed-object pipeline over the Azure material store and key protector (both on fake SDK clients).
/// </summary>
public sealed class AzurePipelineEndToEndTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Registered_key_is_returned_byte_identical_and_never_stored_in_plaintext()
    {
        NamespaceId ns = NamespaceId.Parse("pg-a");
        FakeSecretClient secrets = new();
        using FakeKeyVault vault = new();
        AzureKeyVaultSecretsMaterialStore store = AzureKeyVaultSecretsMaterialStoreTests.Store(secrets);
        AzureKeyVaultKeyProtector protector = AzureKeyVaultKeyProtectorTests.Protector(vault);
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), store, protector, new NamespaceOptions())]);
        GatewayPrincipal client = new("pg-tde-1", ns, GatewayPermissions.DatabaseClient, "test");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        RegisterRequest request = new()
        {
            Kind = ManagedObjectKind.SymmetricKey,
            Material = KeyMaterial.CopyFrom(key),
            Algorithm = "AES",
            LengthBits = 256,
            UsageMask = 12,
            Names = ["azure-e2e"],
        };

        string uid;
        using (ManagedObjectService service = new(registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance))
        {
            uid = (await service.RegisterAsync(client, request, Ct)).Uid;
            using ManagedObjectWithMaterial got = await service.GetAsync(client, uid, Ct);
            Assert.True(got.Material.FixedTimeEquals(key));
        }

        // A fresh instance (no cached keys) unwraps through Key Vault again.
        using (ManagedObjectService other = new(registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance))
        {
            using ManagedObjectWithMaterial again = await other.GetAsync(client, uid, Ct);
            Assert.True(again.Material.FixedTimeEquals(key));
        }

        Assert.NotEmpty(vault.UnwrapCalls);
        Assert.NotEmpty(secrets.ActiveNames);
        foreach (string name in secrets.ActiveNames)
        {
            Assert.StartsWith("kg-pg-a-", name, StringComparison.Ordinal);
            byte[] stored = Convert.FromBase64String(secrets.Inspect(name).Value);
            Assert.False(stored.AsSpan().IndexOf(key) >= 0, "The plaintext key must never reach the secret store.");
        }
    }
}
