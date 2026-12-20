using KeysGateway.Storage;

namespace KeysGateway.Core.Storage;

/// <summary>
/// A material record that a KV write, Transit create or rotation stored and that is not known to be gone: its document
/// write failed and nobody knows whether it took effect, or it is known to be unreferenced but its purge failed.
/// </summary>
/// <param name="Namespace">The namespace.</param>
/// <param name="Mount">The mount, for the log.</param>
/// <param name="Key">The document that the failed write was for.</param>
/// <param name="RecordId">The material record.</param>
/// <param name="Closed">
/// A document that closes the generation (a deleted Transit key, a KV secret with deleted metadata), signed for
/// <paramref name="Key"/>. The reconciler inserts it when the document is still missing, so that a delayed insert of the
/// failed write can no longer take effect. <see langword="null"/> when the record is known to be unreferenced.
/// </param>
/// <param name="Fenced">Whether the record is known to be unreferenced, so that only its purge is left.</param>
internal sealed record Leftover(NamespaceId Namespace, string Mount, MetaKey Key, string RecordId, MetaDocument? Closed, bool Fenced);
