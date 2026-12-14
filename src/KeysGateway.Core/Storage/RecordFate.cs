namespace KeysGateway.Core.Storage;

/// <summary>
/// What <see cref="LeftoverFence"/> found out about a material record whose document write failed with an error.
/// </summary>
internal enum RecordFate
{
    /// <summary>The document could not be read or fenced; nobody knows whether the write took effect. Keep the record.</summary>
    Unknown = 0,

    /// <summary>The document references the record: the write took effect. Keep the record.</summary>
    Referenced,

    /// <summary>The document was missing, and the fence inserted the document that references the record: the write took
    /// effect now. Keep the record.</summary>
    Committed,

    /// <summary>
    /// The document does not reference the record, and a no-op compare-and-swap (or the insert of a closed generation)
    /// made sure that the failed write can no longer take effect. The record may be purged.
    /// </summary>
    Unreferenced,
}
