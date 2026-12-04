using KeysGateway.Core.Translations;
using KeysGateway.Localization;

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
    /// <param name="error">The error category.</param>
    /// <param name="message">A safe message that a client may receive in its own language setting.</param>
    public GatewayException(GatewayError error, LocalizedMessage message)
        : base((message ?? throw new ArgumentNullException(nameof(message))).Text)
    {
        Error = error;
        LocalizedMessage = message;
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    /// <param name="error">The error category.</param>
    /// <param name="message">A safe message that a client may receive in its own language setting.</param>
    /// <param name="innerException">The underlying exception.</param>
    public GatewayException(GatewayError error, LocalizedMessage message, Exception innerException)
        : base((message ?? throw new ArgumentNullException(nameof(message))).Text, innerException)
    {
        Error = error;
        LocalizedMessage = message;
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayException"/> class.</summary>
    public GatewayException()
        : this(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.RequestFailed.GetValue(c)))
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

    /// <summary>Gets the message in a form that can be produced in another language, if it was given so.</summary>
    public LocalizedMessage? LocalizedMessage { get; }

    /// <summary>
    /// Gets the message to send to a client: in <see cref="MessageLanguages.Protocol"/> when the exception was created
    /// with a <see cref="Localization.LocalizedMessage"/>, otherwise <see cref="Exception.Message"/>.
    /// </summary>
    public string ProtocolMessage => LocalizedMessage?.ProtocolText ?? Message;
}
