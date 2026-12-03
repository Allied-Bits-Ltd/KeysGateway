using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>The material store conformance tests against real Key Vault secrets (opt-in, see <see cref="AzureLive"/>).</summary>
public sealed class AzureSecretsLiveConformanceTests : MaterialStoreConformanceTests
{
    protected override string? SkipReason => AzureLive.StoreSkipReason;

    // Listing is not documented as strongly consistent; the tests wait for it to catch up rather than fail on a lag.
    protected override bool ListingIsEventuallyConsistent => true;

    protected override Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
        => Task.FromResult<IMaterialStore>(new AzureKeyVaultSecretsMaterialStore(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = AzureLive.VaultUri!, Prefix = AzureLive.Prefix, OperationTimeout = TimeSpan.FromSeconds(30) },
            AzureLive.Credential));
}
