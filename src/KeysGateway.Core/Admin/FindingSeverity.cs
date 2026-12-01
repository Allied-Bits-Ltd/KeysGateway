namespace KeysGateway.Core.Admin;

/// <summary>The severity of a consistency finding.</summary>
public enum FindingSeverity
{
    /// <summary>Informational; nothing to fix.</summary>
    Info,

    /// <summary>Harmless leftovers (for example orphaned material from an interrupted request); worth cleaning up.</summary>
    Warning,

    /// <summary>A real inconsistency: failed integrity, missing material for a live object, a broken index.</summary>
    Error,
}
