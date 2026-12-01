using System.Security.Cryptography;

using KeysGateway.Core;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// Runs the managed-object pipeline end to end over the AWS store and protector (backed by the in-memory fakes).
/// </summary>
public sealed class AwsPipelineTests
{
    [Fact]
    public async Task Register_and_get_a_key_through_secrets_manager_and_kms()
    {
        using FakeSecretsManager sm = new();
        using FakeKms kms = new();
        using AwsSecretsManagerMaterialStore store = new(new AwsSecretsManagerStoreOptions { Region = "eu-central-1", Prefix = "kg-e2e" }, sm);
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Alias }, kms);

        NamespaceId ns = NamespaceId.Parse("pg-a");
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), store, protector, new NamespaceOptions())]);
        using ManagedObjectService service = new(registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
        GatewayPrincipal client = new("pg-tde-1", ns, GatewayPermissions.DatabaseClient, "test");

        byte[] key = RandomNumberGenerator.GetBytes(32);
        using KeyMaterial material = KeyMaterial.CopyFrom(key);
        ManagedObject created = await service.RegisterAsync(
            client,
            new RegisterRequest
            {
                Kind = ManagedObjectKind.SymmetricKey,
                Material = material,
                Algorithm = "AES",
                LengthBits = 256,
                UsageMask = 12,
                Names = ["tde-principal-key"],
            },
            TestContext.Current.CancellationToken);

        using ManagedObjectWithMaterial fetched = await service.GetAsync(client, created.Uid, TestContext.Current.CancellationToken);
        Assert.True(fetched.Material.FixedTimeEquals(key));

        // The material went to Secrets Manager as ciphertext under the namespace prefix, wrapped by KMS with the key ARN pinned.
        Assert.Equal(1, sm.Count);
        string name = Assert.Single(sm.Creates).Name;
        Assert.StartsWith("kg-e2e/pg-a/", name, StringComparison.Ordinal);
        byte[] stored = sm.RawValue(name)!;
        Assert.False(stored.AsSpan().IndexOf(key.AsSpan(0, 16)) >= 0);
        Assert.NotEmpty(kms.Decrypts);
        Assert.All(kms.Decrypts, d => Assert.Equal(FakeKms.Arn, d.KeyId));

        // A disabled KEK makes unwrapping fail closed as an integrity failure (a fresh instance must unwrap the root key).
        kms.State = Amazon.KeyManagementService.KeyState.Disabled;
        using ManagedObjectService fresh = new(registry, TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(() => fresh.GetAsync(client, created.Uid, TestContext.Current.CancellationToken));
        Assert.Equal(GatewayError.IntegrityFailure, ex.Error);
    }
}
