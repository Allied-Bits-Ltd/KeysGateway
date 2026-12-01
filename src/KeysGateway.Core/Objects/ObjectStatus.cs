using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// The commit status of an object's metadata document.
/// </summary>
public enum ObjectStatus
{
    /// <summary>No status (invalid default).</summary>
    None = 0,

    /// <summary>Creation started; material may not be stored yet. Invisible to clients.</summary>
    Provisional,

    /// <summary>Creation completed. Visible to clients.</summary>
    Committed,

    /// <summary>Creation failed or was superseded. Invisible to clients; kept so names can move to a new generation.</summary>
    Abandoned,
}
