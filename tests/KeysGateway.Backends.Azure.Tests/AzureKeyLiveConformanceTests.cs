using KeysGateway.Protection;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// The key protector conformance tests against a real Key Vault key (opt-in, see <see cref="AzureLive"/>). Unlike the
/// emulator, real Key Vault is expected to answer a tampered unwrap with 400, which is a cryptographic failure.
/// </summary>
[Collection(AzureLive.KeyCollection)]
public sealed class AzureKeyLiveConformanceTests : KeyProtectorConformanceTests
{
    protected override string? SkipReason => AzureLive.KeySkipReason;

    protected override Task<IKeyProtector> CreateProtectorAsync(CancellationToken cancellationToken)
        => Task.FromResult<IKeyProtector>(AzureLive.Protector());
}
