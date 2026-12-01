namespace KeysGateway;

/// <summary>
/// The lifecycle state of a managed object (KMIP 1.4 section 3.22 / KMIP 2.x section 4.57).
/// </summary>
/// <remarks>
/// Transitions are monotonic and validated by the core service; in particular, no transition leaves
/// <see cref="Destroyed"/> or <see cref="DestroyedCompromised"/>.
/// </remarks>
public enum ObjectState
{
    /// <summary>No state (invalid; the default value).</summary>
    None = 0,

    /// <summary>Pre-Active: created or registered, not yet activated.</summary>
    PreActive = 1,

    /// <summary>Active.</summary>
    Active = 2,

    /// <summary>Deactivated.</summary>
    Deactivated = 3,

    /// <summary>Compromised.</summary>
    Compromised = 4,

    /// <summary>Destroyed: the material is no longer available.</summary>
    Destroyed = 5,

    /// <summary>Destroyed and compromised.</summary>
    DestroyedCompromised = 6,
}
