using Azure;
using Azure.Security.KeyVault.Keys;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A key client over <see cref="FakeKeyVault"/> for health checks.</summary>
internal sealed class FakeKeyClient(FakeKeyVault vault) : KeyClient
{
    public override async Task<Response<KeyVaultKey>> GetKeyAsync(string name, string? version = null, CancellationToken cancellationToken = default)
    {
        await vault.Faults.GateAsync(cancellationToken);
        if (!string.Equals(name, FakeKeyVault.KeyName, StringComparison.OrdinalIgnoreCase))
        {
            throw new RequestFailedException(404, "Key not found.", "KeyNotFound", null);
        }

        if (!string.IsNullOrEmpty(version) && !vault.HasVersion(version))
        {
            throw new RequestFailedException(404, "Key version not found.", "KeyNotFound", null);
        }

        return Response.FromValue(vault.Key(version), FakeResponse.Ok);
    }
}
