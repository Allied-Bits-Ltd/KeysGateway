namespace KeysGateway.Core.Transit;

/// <summary>
/// A configured Transit mount.
/// </summary>
/// <param name="Path">The mount path without leading or trailing slash, for example "transit".</param>
/// <param name="Namespace">The gateway namespace that stores the mount's keys.</param>
public sealed record TransitMount(string Path, NamespaceId Namespace)
{
    /// <summary>Gets the free-text description reported by sys/mounts.</summary>
    public string Description { get; init; } = string.Empty;
}
