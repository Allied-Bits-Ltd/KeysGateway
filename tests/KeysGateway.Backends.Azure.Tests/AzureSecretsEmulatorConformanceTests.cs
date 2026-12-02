using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureSecretsEmulatorConformanceTests : MaterialStoreConformanceTests
{
    protected override string? SkipReason => AzureEmulator.SkipReason;

    protected override Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
        => Task.FromResult<IMaterialStore>(new AzureKeyVaultSecretsMaterialStore(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = AzureEmulator.VaultUri!, Prefix = "kgemu", OperationTimeout = TimeSpan.FromSeconds(30) },
            AzureEmulator.Secrets()));
}
