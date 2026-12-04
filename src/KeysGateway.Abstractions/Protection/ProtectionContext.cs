namespace KeysGateway.Protection;

/// <summary>
/// Context bound to a wrapped DEK, so a wrapped key cannot be moved to another object or namespace.
/// </summary>
/// <param name="Namespace">The namespace.</param>
/// <param name="Purpose">What the DEK protects, for example an object identifier or "ns-root".</param>
public sealed record ProtectionContext(NamespaceId Namespace, string Purpose)
{
    /// <summary>Returns the context as key-value pairs, in a stable order, for providers such as AWS KMS.</summary>
    /// <returns>The pairs.</returns>
    public IReadOnlyList<KeyValuePair<string, string>> ToPairs() =>
    [
        new("kg:ns", Namespace.Value), // fixed text: protection context key bound to wrapped keys
        new("kg:purpose", Purpose), // fixed text: protection context key bound to wrapped keys
    ];
}
