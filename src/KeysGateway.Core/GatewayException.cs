namespace KeysGateway.Core;

/// <summary>
/// An error raised by the core service. The message is safe to log: it never contains key material, secret values,
/// tokens or credentials.
/// </summary>
public sealed class GatewayException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    /// <param name="error">The error category.</param>
    /// <param name="message">A safe message.</param>
    public GatewayException(GatewayError error, string message)
        : base(message)
    {
        Error = error;
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    /// <param name="error">The error category.</param>
    /// <param name="message">A safe message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public GatewayException(GatewayError error, string message, Exception innerException)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    public GatewayException()
        : this(GatewayError.InvalidRequest, "The request failed.")
    {
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    /// <param name="message">A safe message.</param>
    public GatewayException(string message)
        : this(GatewayError.InvalidRequest, message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    /// <param name="message">A safe message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public GatewayException(string message, Exception innerException)
        : this(GatewayError.InvalidRequest, message, innerException)
    {
    }

    /// <summary>Gets the error category.</summary>
    public GatewayError Error { get; }
}
