using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// Thrown when a store operation conflicts with existing data, for example when a record identifier already exists.
/// </summary>
public sealed class StorageConflictException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="StorageConflictException"/> class.</summary>
    public StorageConflictException()
        : base(AbstractionsMessages.StorageConflict.CurrentValue)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StorageConflictException"/> class.</summary>
    /// <param name="message">The message. It must not contain secrets.</param>
    public StorageConflictException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StorageConflictException"/> class.</summary>
    /// <param name="message">The message. It must not contain secrets.</param>
    /// <param name="innerException">The underlying exception.</param>
    public StorageConflictException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StorageConflictException"/> class with a reason.</summary>
    /// <param name="message">The message.</param>
    /// <param name="reason">Why the operation was refused.</param>
    public StorageConflictException(string message, StorageConflictReason reason)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>Gets why the operation was refused.</summary>
    public StorageConflictReason Reason { get; }
}
