using KeysGateway.Protection;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>The key protector conformance tests against real KMS (opt-in, see <see cref="AwsLive"/>).</summary>
[Collection(AwsLive.KeyCollection)]
public sealed class AwsKmsLiveConformanceTests : KeyProtectorConformanceTests
{
    protected override string? SkipReason => AwsLive.SkipReason;

    protected override Task<IKeyProtector> CreateProtectorAsync(CancellationToken cancellationToken)
        => Task.FromResult<IKeyProtector>(new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = AwsLive.Region!, KeyId = AwsLive.KmsKeyId! }));
}
