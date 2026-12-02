using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

public sealed class AwsKmsEmulatorConformanceTests : KeyProtectorConformanceTests
{
    private AmazonKeyManagementServiceClient? client;

    protected override string? SkipReason => AwsEmulator.SkipReason;

    protected override async Task<IKeyProtector> CreateProtectorAsync(CancellationToken cancellationToken)
    {
        client = AwsEmulator.Kms();
        (string keyArn, _) = await AwsEmulator.CreateKeyAsync(client, cancellationToken);
        return new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = AwsEmulator.Region, KeyId = keyArn }, client);
    }

    protected override ValueTask DisposeResourcesAsync()
    {
        client?.Dispose();
        return ValueTask.CompletedTask;
    }
}
