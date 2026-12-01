using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// Resolves configured namespaces.
/// </summary>
public interface INamespaceRegistry
{
    /// <summary>Returns a namespace, or throws <see cref="GatewayException"/> if it is not configured.</summary>
    /// <param name="id">The namespace identifier.</param>
    /// <returns>The namespace.</returns>
    GatewayNamespace GetNamespace(NamespaceId id);
}
