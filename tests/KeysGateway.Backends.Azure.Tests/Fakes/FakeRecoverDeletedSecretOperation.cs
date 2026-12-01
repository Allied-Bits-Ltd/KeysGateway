using Azure;
using Azure.Security.KeyVault.Secrets;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A completed recover operation.</summary>
internal sealed class FakeRecoverDeletedSecretOperation(SecretProperties value) : RecoverDeletedSecretOperation
{
    public override string Id => value.Name;

    public override SecretProperties Value => value;

    public override bool HasCompleted => true;

    public override bool HasValue => true;

    public override Response GetRawResponse() => FakeResponse.Ok;

    public override Response UpdateStatus(CancellationToken cancellationToken = default) => GetRawResponse();

    public override ValueTask<Response> UpdateStatusAsync(CancellationToken cancellationToken = default) => new(GetRawResponse());

    public override ValueTask<Response<SecretProperties>> WaitForCompletionAsync(CancellationToken cancellationToken = default)
        => new(Response.FromValue(value, GetRawResponse()));

    public override ValueTask<Response<SecretProperties>> WaitForCompletionAsync(TimeSpan pollingInterval, CancellationToken cancellationToken)
        => new(Response.FromValue(value, GetRawResponse()));
}
