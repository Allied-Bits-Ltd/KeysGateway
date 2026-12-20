namespace KeysGateway.Core.Admin;

/// <summary>
/// The result of an offline metadata rebuild. It lists object names and KV paths so that an operator
/// can review every recovered item; it never contains key material or secret values. Store it like the metadata itself.
/// </summary>
public sealed record RebuildReport
{
    /// <summary>Gets the namespace.</summary>
    public required NamespaceId Namespace { get; init; }

    /// <summary>Gets the number of listing passes needed until two consecutive passes agreed.</summary>
    public int ListingPasses { get; init; }

    /// <summary>Gets the number of material records listed.</summary>
    public int MaterialRecords { get; init; }

    /// <summary>Gets the records skipped because they carry the destroyed tag (destroyed keys are never resurrected).</summary>
    public IReadOnlyList<string> SkippedDestroyed { get; init; } = [];

    /// <summary>Gets the records skipped because they are scheduled for deletion.</summary>
    public IReadOnlyList<string> SkippedPendingDeletion { get; init; } = [];

    /// <summary>Gets the records skipped because they failed verification, with the reason.</summary>
    public IReadOnlyList<RebuildIssue> FailedVerification { get; init; } = [];

    /// <summary>Gets ambiguities that were resolved or that left an item out; each needs review.</summary>
    public IReadOnlyList<RebuildIssue> Conflicts { get; init; } = [];

    /// <summary>
    /// Gets the choices made between competing material records from their contents alone (creation time, KV version).
    /// They are expected after a KEK re-wrap or for KV secrets with several versions, but someone who can write the
    /// material store and encrypt under the KEK can forge such records; review each one.
    /// </summary>
    public IReadOnlyList<RebuildDecision> Decisions { get; init; } = [];

    /// <summary>
    /// Gets what the operator must set again before switching to the rebuilt store, by item. Each recovered Transit key with
    /// more than one version is listed: its <c>min_decryption_version</c> is back at 1, so versions that were retired
    /// decrypt again.
    /// </summary>
    public IReadOnlyList<RebuildIssue> Warnings { get; init; } = [];

    /// <summary>Gets the recovered managed objects.</summary>
    public IReadOnlyList<RecoveredObject> Objects { get; init; } = [];

    /// <summary>Gets the recovered KV secrets.</summary>
    public IReadOnlyList<RecoveredKvSecret> KvSecrets { get; init; } = [];

    /// <summary>Gets the recovered Transit keys.</summary>
    public IReadOnlyList<RecoveredTransitKey> TransitKeys { get; init; } = [];

    /// <summary>
    /// Gets the check value of the new namespace root key that the rebuild created. Set it as
    /// <c>Namespaces:&lt;id&gt;:RootKeyCheck</c> before switching the gateway to the rebuilt store.
    /// </summary>
    public string RootKeyCheck { get; init; } = string.Empty;
}
