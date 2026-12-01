namespace KeysGateway.Core.Objects;

/// <summary>The destroy modes.</summary>
public enum DestroyMode
{
    /// <summary>Wait <see cref="DestroyPolicy.Days"/> days, then request deletion with the backend's recovery window.</summary>
    Grace = 0,

    /// <summary>Request deletion with the backend's recovery window at once.</summary>
    Immediate,

    /// <summary>Force-delete at once, without backend recovery.</summary>
    Purge,
}
