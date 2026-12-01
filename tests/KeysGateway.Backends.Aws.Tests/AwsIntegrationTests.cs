using System.Security.Cryptography;

using Amazon;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// Opt-in tests against real AWS. They run only when KEYSGATEWAY_AWS_IT_KMS_KEY_ID, KEYSGATEWAY_AWS_IT_PREFIX and
/// KEYSGATEWAY_AWS_IT_REGION are set (credentials from the SDK default chain). They create no resources other than
/// secrets under the given prefix, and remove those with ForceDeleteWithoutRecovery. Never run in CI by default.
/// </summary>
public sealed class AwsIntegrationTests
{
    private static readonly string? KmsKeyId = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_KMS_KEY_ID");
    private static readonly string? Prefix = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_PREFIX");
    private static readonly string? Region = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_REGION");

    [Fact]
    public async Task Real_kms_and_secrets_manager_round_trip()
    {
        if (string.IsNullOrEmpty(KmsKeyId) || string.IsNullOrEmpty(Prefix) || string.IsNullOrEmpty(Region))
        {
            Assert.Skip("Not executed: set KEYSGATEWAY_AWS_IT_KMS_KEY_ID, KEYSGATEWAY_AWS_IT_PREFIX and KEYSGATEWAY_AWS_IT_REGION to run against real AWS (creates billable secrets under the prefix).");
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = Region, KeyId = KmsKeyId });
        using AwsSecretsManagerMaterialStore store = new(new AwsSecretsManagerStoreOptions { Region = Region, Prefix = Prefix });

        BackendHealth kmsHealth = await protector.CheckHealthAsync(ct);
        Assert.Equal(BackendHealthStatus.Healthy, kmsHealth.Status);
        Assert.Equal(BackendHealthStatus.Healthy, (await store.CheckHealthAsync(ct)).Status);

        ProtectionContext context = new(NamespaceId.Parse("it"), "integration");
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, context, ct);
        using (KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, context, ct))
        {
            Assert.True(unwrapped.FixedTimeEquals(dek));
        }

        MaterialPartition partition = new(NamespaceId.Parse("it"));
        MaterialRecordId id = MaterialRecordId.New();
        try
        {
            ProtectedRecord record = new(1, wrapped.Ciphertext);
            await store.PutAsync(partition, id, record, ct);
            await store.PutAsync(partition, id, record, ct); // idempotent retry
            ProtectedRecord? read = await store.GetAsync(partition, id, ct);
            Assert.NotNull(read);
            Assert.Equal(record.Payload.ToArray(), read.Payload.ToArray());
            await store.MarkDestroyedAsync(partition, id, ct);
        }
        finally
        {
            // Always clean up, even if an assertion failed.
            using AmazonSecretsManagerClient cleanup = new(RegionEndpoint.GetBySystemName(Region));
            await cleanup.DeleteSecretAsync(
                new DeleteSecretRequest { SecretId = $"{Prefix}/it/{id.Value}", ForceDeleteWithoutRecovery = true },
                CancellationToken.None);
        }
    }
}
