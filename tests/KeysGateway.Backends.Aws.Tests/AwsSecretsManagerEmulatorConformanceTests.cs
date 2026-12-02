using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

public sealed class AwsSecretsManagerEmulatorConformanceTests : MaterialStoreConformanceTests
{
    private AmazonSecretsManagerClient? client;

    protected override string? SkipReason => AwsEmulator.SkipReason;

    protected override Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
    {
        client = AwsEmulator.SecretsManager();
        return Task.FromResult<IMaterialStore>(new AwsSecretsManagerMaterialStore(
            new AwsSecretsManagerStoreOptions { Region = AwsEmulator.Region, Prefix = "kg-emu" },
            client));
    }

    protected override ValueTask DisposeResourcesAsync()
    {
        client?.Dispose();
        return ValueTask.CompletedTask;
    }
}
