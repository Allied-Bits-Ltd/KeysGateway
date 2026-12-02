using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>KEK safety checks against the emulator: a disabled or deleted key makes the protector unsafe.</summary>
public sealed class AwsKmsEmulatorSafetyTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Disabled_or_pending_deletion_key_is_reported_unsafe()
    {
        if (AwsEmulator.SkipReason is { } reason)
        {
            Assert.Skip(reason);
        }

        using AmazonKeyManagementServiceClient kms = AwsEmulator.Kms();
        (string keyArn, string keyId) = await AwsEmulator.CreateKeyAsync(kms, Ct);
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = AwsEmulator.Region, KeyId = keyArn }, kms);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        await kms.DisableKeyAsync(new DisableKeyRequest { KeyId = keyId }, Ct);
        Assert.Equal(BackendHealthStatus.Unsafe, (await protector.CheckHealthAsync(Ct)).Status);

        await kms.EnableKeyAsync(new EnableKeyRequest { KeyId = keyId }, Ct);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);

        await kms.ScheduleKeyDeletionAsync(new ScheduleKeyDeletionRequest { KeyId = keyId, PendingWindowInDays = 7 }, Ct);
        Assert.Equal(BackendHealthStatus.Unsafe, (await protector.CheckHealthAsync(Ct)).Status);
    }
}
