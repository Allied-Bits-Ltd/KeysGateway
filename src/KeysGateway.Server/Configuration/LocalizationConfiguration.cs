namespace KeysGateway.Server.Configuration;

/// <summary>
/// The language of the gateway's messages (<c>KeysGateway:Localization</c>): logs, errors, health problems, configuration
/// errors and the output of the command-line tools. One language for the whole process; a change needs a restart.
/// Protocol text that clients match on (for example Vault's <c>permission denied</c>) is never translated; other texts
/// sent to clients are translated only if <see cref="LocalizeProtocolMessages"/> is on.
/// </summary>
public sealed class LocalizationConfiguration
{
    /// <summary>
    /// Gets or sets the culture name, for example <c>en</c> or <c>de-AT</c>. Empty means the built-in (English) texts. A
    /// regional culture without its own translation falls back to its language, then to English.
    /// </summary>
    public string? Culture { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether texts sent to KMIP and Vault clients (KMIP Result Messages, the gateway's
    /// own Vault error descriptions) use <see cref="Culture"/> too. Off by default: clients receive English, as before.
    /// </summary>
    public bool LocalizeProtocolMessages { get; set; }
}
