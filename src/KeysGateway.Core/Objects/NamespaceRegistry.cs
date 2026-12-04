using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// A fixed set of namespaces.
/// </summary>
public sealed class NamespaceRegistry : INamespaceRegistry
{
    private readonly Dictionary<NamespaceId, GatewayNamespace> namespaces;

    /// <summary>Initializes a new instance of the <see cref="NamespaceRegistry"/> class.</summary>
    /// <param name="namespaces">The namespaces.</param>
    public NamespaceRegistry(IEnumerable<GatewayNamespace> namespaces)
    {
        this.namespaces = namespaces.ToDictionary(n => n.Id);
    }

    /// <summary>Gets every configured namespace.</summary>
    public IReadOnlyCollection<GatewayNamespace> Namespaces => namespaces.Values;

    /// <inheritdoc/>
    public GatewayNamespace GetNamespace(NamespaceId id)
        => namespaces.TryGetValue(id, out GatewayNamespace? ns)
            ? ns
            : throw new GatewayException(GatewayError.PermissionDenied, new LocalizedMessage(c => CoreMessages.NamespaceNotConfigured.GetValue(c)));
}
