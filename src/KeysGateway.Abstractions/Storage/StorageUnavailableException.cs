using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// Thrown when a backend is unavailable, throttling, or failed in a way that may succeed on retry.
/// </summary>
public sealed class StorageUnavailableException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="StorageUnavailableException"/> class.</summary>
    public StorageUnavailableException()
        : base(AbstractionsMessages.StorageUnavailable.CurrentValue)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StorageUnavailableException"/> class.</summary>
    /// <param name="message">The message. It must not contain secrets.</param>
    public StorageUnavailableException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StorageUnavailableException"/> class.</summary>
    /// <param name="message">The message. It must not contain secrets.</param>
    /// <param name="innerException">The underlying exception.</param>
    public StorageUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
