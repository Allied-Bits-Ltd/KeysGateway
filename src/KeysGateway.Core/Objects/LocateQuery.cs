using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// A locate query (KMIP Locate). All given criteria must match.
/// </summary>
public sealed record LocateQuery
{
    /// <summary>Gets the name to match exactly.</summary>
    public string? Name { get; init; }

    /// <summary>Gets the kind to match.</summary>
    public ManagedObjectKind? Kind { get; init; }

    /// <summary>Gets the state to match. Without it, destroyed objects are omitted (they are tombstones).</summary>
    public ObjectState? State { get; init; }

    /// <summary>Gets the object group to match.</summary>
    public string? Group { get; init; }

    /// <summary>Gets the algorithm to match.</summary>
    public string? Algorithm { get; init; }

    /// <summary>Gets the cryptographic length to match.</summary>
    public int? LengthBits { get; init; }

    /// <summary>Gets the number of matches to skip.</summary>
    public int Offset { get; init; }

    /// <summary>Gets the maximum number of results; <see langword="null"/> for the server limit.</summary>
    public int? MaxItems { get; init; }
}
