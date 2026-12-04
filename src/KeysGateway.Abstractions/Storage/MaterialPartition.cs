using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// The partition of a material store that belongs to one namespace (for example, a name prefix).
/// </summary>
public readonly record struct MaterialPartition
{
    /// <summary>Initializes a new instance of the <see cref="MaterialPartition"/> struct.</summary>
    /// <param name="ns">The namespace. It must not be the uninitialized default.</param>
    public MaterialPartition(NamespaceId ns)
    {
        if (ns.IsDefault)
        {
            throw new ArgumentException(AbstractionsMessages.NamespaceUninitialized.CurrentValue, nameof(ns));
        }

        Namespace = ns;
    }

    /// <summary>Gets the namespace.</summary>
    public NamespaceId Namespace { get; }
}
