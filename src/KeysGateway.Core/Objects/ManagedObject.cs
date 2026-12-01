using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// The protocol-neutral metadata of a managed object, as stored (MAC-protected) in the metadata store.
/// </summary>
public sealed record ManagedObject
{
    /// <summary>Gets the document format version.</summary>
    public int Format { get; init; } = 1;

    /// <summary>Gets the revision, incremented on every write.</summary>
    public long Revision { get; init; }

    /// <summary>Gets the unique identifier.</summary>
    public required string Uid { get; init; }

    /// <summary>Gets the kind.</summary>
    public required ManagedObjectKind Kind { get; init; }

    /// <summary>Gets the commit status.</summary>
    public ObjectStatus Status { get; init; }

    /// <summary>Gets the lifecycle state.</summary>
    public ObjectState State { get; init; }

    /// <summary>Gets the algorithm, for example "AES"; empty if not applicable.</summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>Gets the cryptographic length in bits.</summary>
    public int? LengthBits { get; init; }

    /// <summary>Gets the usage mask (KMIP Cryptographic Usage Mask bits).</summary>
    public int? UsageMask { get; init; }

    /// <summary>Gets the names, unique within the namespace.</summary>
    public IReadOnlyList<string> Names { get; init; } = [];

    /// <summary>Gets the name-index generation claimed for each name, in the same order as <see cref="Names"/>.</summary>
    public IReadOnlyList<int> NameGenerations { get; init; } = [];

    /// <summary>Gets the object groups.</summary>
    public IReadOnlyList<string> Groups { get; init; } = [];

    /// <summary>Gets the creation time (KMIP Initial Date).</summary>
    public DateTimeOffset Created { get; init; }

    /// <summary>Gets the time of the last change (KMIP Last Change Date).</summary>
    public DateTimeOffset LastChange { get; init; }

    /// <summary>Gets the activation date.</summary>
    public DateTimeOffset? ActivationDate { get; init; }

    /// <summary>Gets the deactivation date.</summary>
    public DateTimeOffset? DeactivationDate { get; init; }

    /// <summary>Gets the destroy date.</summary>
    public DateTimeOffset? DestroyDate { get; init; }

    /// <summary>Gets the compromise date (set by a Revoke with a compromise reason).</summary>
    public DateTimeOffset? CompromiseDate { get; init; }

    /// <summary>Gets the compromise occurrence date.</summary>
    public DateTimeOffset? CompromiseOccurrenceDate { get; init; }

    /// <summary>Gets the revocation reason code (KMIP Revocation Reason Code value), if revoked.</summary>
    public int? RevocationReasonCode { get; init; }

    /// <summary>Gets the revocation message, if any.</summary>
    public string? RevocationMessage { get; init; }

    /// <summary>
    /// Gets the date on which the material of a destroyed object is handed to the backend for deletion
    /// (the namespace's destroy policy).
    /// </summary>
    public DateTimeOffset? MaterialDeletionDate { get; init; }

    /// <summary>Gets a value indicating whether the material record has been tagged as destroyed in the backend.</summary>
    public bool MaterialDestroyTagged { get; init; }

    /// <summary>Gets a value indicating whether backend deletion of the material has been requested.</summary>
    public bool MaterialDeletionRequested { get; init; }

    /// <summary>Gets the date after which the backend can no longer recover the material, if the backend reported one.</summary>
    public DateTimeOffset? MaterialRecoverableUntil { get; init; }

    /// <summary>Gets the material record identifier.</summary>
    public string? MaterialRecordId { get; init; }

    /// <summary>Gets the material MAC (base64), HMAC under K_meta, verified on every read.</summary>
    public string? MaterialMac { get; init; }

    /// <summary>Gets the material length in bytes.</summary>
    public int MaterialLength { get; init; }

    /// <summary>
    /// Gets a value indicating whether the object was re-created by the offline metadata rebuild from its
    /// sealed descriptor. Changes made after creation (state transitions, added names, attributes) were not recoverable,
    /// so an operator should review it.
    /// </summary>
    public bool Recovered { get; init; }

    /// <summary>
    /// Returns the object with its date-driven state applied (KMIP 1.4 §3.22): a Pre-Active object whose Activation
    /// Date has passed is Active, and a Pre-Active or Active object whose Deactivation Date has passed is Deactivated.
    /// The stored state catches up on the next write.
    /// </summary>
    /// <param name="now">The current time.</param>
    /// <returns>The object, or a copy with the effective state.</returns>
    public ManagedObject WithEffectiveState(DateTimeOffset now)
    {
        ObjectState state = State;
        if (state == ObjectState.PreActive && ActivationDate is { } activation && activation <= now)
        {
            state = ObjectState.Active;
        }

        if (state is ObjectState.PreActive or ObjectState.Active && DeactivationDate is { } deactivation && deactivation <= now)
        {
            state = ObjectState.Deactivated;
        }

        return state == State ? this : this with { State = state };
    }

    /// <summary>
    /// Gets protocol-specific attributes that the core does not interpret but must preserve, keyed by
    /// "{protocol}:{name}#{index}" with an encoded value (for KMIP: base64 TTLV of the attribute value).
    /// </summary>
    public IReadOnlyDictionary<string, string> ProtocolAttributes { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);
}
