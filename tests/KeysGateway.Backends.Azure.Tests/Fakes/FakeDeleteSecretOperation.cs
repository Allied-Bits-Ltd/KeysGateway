using Azure;
using Azure.Security.KeyVault.Secrets;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A completed delete operation (the SDK type has a protected constructor and virtual members for mocking).</summary>
internal sealed class FakeDeleteSecretOperation(DeletedSecret value) : DeleteSecretOperation
{
    public override string Id => value.Name;

    public override DeletedSecret Value => value;

    public override bool HasCompleted => true;

    public override bool HasValue => true;

    public override Response GetRawResponse() => FakeResponse.Ok;

    public override Response UpdateStatus(CancellationToken cancellationToken = default) => GetRawResponse();

    public override ValueTask<Response> UpdateStatusAsync(CancellationToken cancellationToken = default) => new(GetRawResponse());

    public override ValueTask<Response<DeletedSecret>> WaitForCompletionAsync(CancellationToken cancellationToken = default)
        => new(Response.FromValue(value, GetRawResponse()));

    public override ValueTask<Response<DeletedSecret>> WaitForCompletionAsync(TimeSpan pollingInterval, CancellationToken cancellationToken)
        => new(Response.FromValue(value, GetRawResponse()));
}
