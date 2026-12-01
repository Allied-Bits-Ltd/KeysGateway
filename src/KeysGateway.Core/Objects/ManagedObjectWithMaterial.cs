using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// A managed object together with its plaintext material. The caller must dispose it.
/// </summary>
/// <param name="Metadata">The metadata.</param>
/// <param name="Material">The plaintext material.</param>
public sealed record ManagedObjectWithMaterial(ManagedObject Metadata, KeyMaterial Material) : IDisposable
{
    /// <inheritdoc/>
    public void Dispose() => Material.Dispose();
}
