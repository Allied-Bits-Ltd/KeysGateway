using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>The material store conformance tests against real Secrets Manager (opt-in, see <see cref="AwsLive"/>).</summary>
public sealed class AwsSecretsManagerLiveConformanceTests : MaterialStoreConformanceTests
{
    protected override string? SkipReason => AwsLive.SkipReason;

    // ListSecrets is eventually consistent.
    protected override bool ListingIsEventuallyConsistent => true;

    protected override Task<IMaterialStore> CreateStoreAsync(CancellationToken cancellationToken)
        => Task.FromResult<IMaterialStore>(new AwsSecretsManagerMaterialStore(
            new AwsSecretsManagerStoreOptions { Region = AwsLive.Region!, Prefix = AwsLive.Prefix! }));
}
