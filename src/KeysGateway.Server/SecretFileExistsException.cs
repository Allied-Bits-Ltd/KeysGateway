namespace KeysGateway.Server;

/// <summary>Something already exists where a new secret file was to be created.</summary>
internal sealed class SecretFileExistsException : IOException
{
    /// <summary>Initializes a new instance of the <see cref="SecretFileExistsException"/> class.</summary>
    public SecretFileExistsException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SecretFileExistsException"/> class.</summary>
    /// <param name="message">The path that exists.</param>
    public SecretFileExistsException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SecretFileExistsException"/> class.</summary>
    /// <param name="message">The path that exists.</param>
    /// <param name="innerException">The underlying exception.</param>
    public SecretFileExistsException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
