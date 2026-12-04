using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// A metadata partition: all keys of one namespace.
/// </summary>
public readonly record struct MetaPartition
{
    /// <summary>Initializes a new instance of the <see cref="MetaPartition"/> struct.</summary>
    /// <param name="ns">The namespace. It must not be the uninitialized default.</param>
    public MetaPartition(NamespaceId ns)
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
