using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// Per-namespace behaviour settings.
/// </summary>
public sealed record NamespaceOptions
{
    /// <summary>Gets a value indicating whether Get is allowed on Deactivated and Compromised objects (default true).</summary>
    public bool AllowGetWhenDeactivated { get; init; } = true;

    /// <summary>Gets a value indicating whether Destroy is allowed at all (default false).</summary>
    public bool AllowDestroy { get; init; }

    /// <summary>
    /// Gets the expected root-key check value (<see cref="Protection.NamespaceKeys.CheckValue"/>), or
    /// <see langword="null"/> when it is not pinned. When set, a root key document that does not match it, or a missing
    /// one, makes the namespace refuse to serve instead of trusting (or creating) a root key.
    /// </summary>
    public string? RootKeyCheck { get; init; }

    /// <summary>Gets what happens to the material of a destroyed object (default Grace(30)).</summary>
    public DestroyPolicy DestroyPolicy { get; init; } = DestroyPolicy.Grace(30);

    /// <summary>Gets how long a Provisional document may exist before it is considered abandoned (default 15 minutes).</summary>
    public TimeSpan ProvisionalTimeout { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Gets the server limit for Locate results (default 1000).</summary>
    public int MaxLocateResults { get; init; } = 1000;

    /// <summary>Gets the maximum number of names per object (default 16).</summary>
    public int MaxNamesPerObject { get; init; } = 16;

    /// <summary>Gets the maximum name length in characters (default 1024).</summary>
    public int MaxNameLength { get; init; } = 1024;

    /// <summary>
    /// Gets the most Object Groups one object may have (default 64). Groups are repeatable attributes, so without a
    /// bound one client could grow an object's signed document, its index rows and the cost of every attribute operation
    /// without limit.
    /// </summary>
    public int MaxGroupsPerObject { get; init; } = 64;
}
