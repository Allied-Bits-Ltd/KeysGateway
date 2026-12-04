using System.Globalization;

using KeysGateway.Core;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// An error returned in a KMIP batch item: Result Status Operation Failed with a result reason and a safe message.
/// </summary>
public sealed class KmipException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="KmipException"/> class.</summary>
    /// <param name="reason">The result reason.</param>
    /// <param name="message">A safe message (never contains secrets).</param>
    public KmipException(KmipResultReason reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>Initializes a new instance of the <see cref="KmipException"/> class.</summary>
    /// <param name="reason">The result reason.</param>
    /// <param name="message">A safe message (never contains secrets) that a client may receive in its own language setting.</param>
    public KmipException(KmipResultReason reason, LocalizedMessage message)
        : base((message ?? throw new ArgumentNullException(nameof(message))).Text)
    {
        Reason = reason;
        LocalizedMessage = message;
    }

    /// <summary>Initializes a new instance of the <see cref="KmipException"/> class.</summary>
    public KmipException()
        : this(KmipResultReason.GeneralFailure, new LocalizedMessage(c => KmipMessages.OperationFailed.GetValue(c)))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="KmipException"/> class.</summary>
    /// <param name="message">A safe message.</param>
    public KmipException(string message)
        : this(KmipResultReason.GeneralFailure, message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="KmipException"/> class.</summary>
    /// <param name="message">A safe message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public KmipException(string message, Exception innerException)
        : base(message, innerException)
    {
        Reason = KmipResultReason.GeneralFailure;
    }

    /// <summary>Gets the result reason.</summary>
    public KmipResultReason Reason { get; }

    /// <summary>Gets or sets the result status (Operation Failed unless stated otherwise).</summary>
    public KmipResultStatus Status { get; init; } = KmipResultStatus.OperationFailed;

    /// <summary>Gets the message in a form that can be produced in another language, if it was given so.</summary>
    public LocalizedMessage? LocalizedMessage { get; }

    /// <summary>
    /// Gets the Result Message to send to the client: in <see cref="MessageLanguages.Protocol"/> when the exception was
    /// created with a <see cref="Localization.LocalizedMessage"/>, otherwise <see cref="Exception.Message"/>.
    /// </summary>
    public string ProtocolMessage => LocalizedMessage?.ProtocolText ?? Message;

    /// <summary>Creates an "Invalid Field" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException InvalidField(string message) => new(KmipResultReason.InvalidField, message);

    /// <summary>Creates an "Invalid Field" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException InvalidField(LocalizedMessage message) => new(KmipResultReason.InvalidField, message);

    /// <summary>Creates a "Feature Not Supported" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException NotSupported(string message) => new(KmipResultReason.FeatureNotSupported, message);

    /// <summary>Creates a "Feature Not Supported" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException NotSupported(LocalizedMessage message) => new(KmipResultReason.FeatureNotSupported, message);

    /// <summary>Creates an "Invalid Message" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException InvalidMessage(string message) => new(KmipResultReason.InvalidMessage, message);

    /// <summary>Creates an "Invalid Message" error.</summary>
    /// <param name="message">A safe message.</param>
    /// <returns>The exception.</returns>
    public static KmipException InvalidMessage(LocalizedMessage message) => new(KmipResultReason.InvalidMessage, message);
}
