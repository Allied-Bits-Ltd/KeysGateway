namespace KeysGateway.Storage;

/// <summary>
/// The kind of material deletion.
/// </summary>
public enum DeletionKind
{
    /// <summary>No deletion kind (invalid; the default value).</summary>
    None = 0,

    /// <summary>Recoverable deletion after a window.</summary>
    Window = 1,

    /// <summary>Immediate deletion without recovery.</summary>
    Purge = 2,
}
