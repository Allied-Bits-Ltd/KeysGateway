namespace KeysGateway.Storage;

/// <summary>Why a material store refused an operation with <see cref="StorageConflictException"/>.</summary>
public enum StorageConflictReason
{
    /// <summary>Not given. Callers treat it as <see cref="Gone"/> for deletions and as a conflict otherwise.</summary>
    Unspecified = 0,

    /// <summary>A record with this identifier already exists.</summary>
    Exists = 1,

    /// <summary>The record does not exist (any more): a deletion has nothing left to do.</summary>
    Gone = 2,

    /// <summary>
    /// The backend refused the operation and the record still exists, for example a purge refused by purge protection or
    /// a change to a record that is already scheduled for deletion. A deletion must not be recorded as done.
    /// </summary>
    Refused = 3,
}
