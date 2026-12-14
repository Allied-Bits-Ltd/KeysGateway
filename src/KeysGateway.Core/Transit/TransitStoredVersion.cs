namespace KeysGateway.Core.Transit;

/// <summary>
/// A version entry in a Transit key document: where its material record is and how to verify it.
/// </summary>
internal sealed record TransitStoredVersion
{
    public int Version { get; init; }

    public required string Uid { get; init; }

    public required string RecordId { get; init; }

    public required string MaterialMac { get; init; }

    public int Length { get; init; }

    public DateTimeOffset Created { get; init; }

    public DateTimeOffset? DeletionTime { get; init; }

    public bool Destroyed { get; init; }

    // Material retirement of a destroyed version, as for KV versions: when backend deletion is due (by the
    // namespace's destroy policy), whether the record was tagged as destroyed, and whether deletion was requested.
    public DateTimeOffset? MaterialDeletionDate { get; init; }

    public bool MaterialDestroyTagged { get; init; }

    public bool MaterialDeletionRequested { get; init; }

    // Whether the reconciler still has work to do on this version's material.
    public bool RetirementPending => Destroyed && !MaterialDeletionRequested;
}
