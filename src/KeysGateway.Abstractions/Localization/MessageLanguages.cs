using System.Globalization;

namespace KeysGateway.Localization;

/// <summary>
/// The languages of the gateway's texts: one for messages the operator reads (logs, errors, health problems, command
/// output) and one for texts sent to KMIP and Vault clients. Both are set once at start-up by the host, before any
/// message is produced. <see cref="CultureInfo.InvariantCulture"/> stands for the built-in (English) texts.
/// </summary>
public static class MessageLanguages
{
    /// <summary>Gets the culture of the messages the operator reads.</summary>
    public static CultureInfo Messages { get; private set; } = CultureInfo.InvariantCulture;

    /// <summary>
    /// Gets the culture of texts sent to clients: the built-in (English) texts unless the host is configured to send
    /// them in the language of the messages. Protocol strings that clients match on are never translated.
    /// </summary>
    public static CultureInfo Protocol { get; private set; } = CultureInfo.InvariantCulture;

    /// <summary>Sets the languages.</summary>
    /// <param name="messages">The culture of the messages the operator reads.</param>
    /// <param name="localizeProtocol">Whether texts sent to clients use the same culture (otherwise English).</param>
    public static void Set(CultureInfo messages, bool localizeProtocol)
    {
        ArgumentNullException.ThrowIfNull(messages);
        Messages = messages;
        Protocol = localizeProtocol ? messages : CultureInfo.InvariantCulture;
    }
}
