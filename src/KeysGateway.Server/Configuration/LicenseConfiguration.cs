namespace KeysGateway.Server.Configuration;

/// <summary>
/// The licence key (<c>KeysGateway:License</c>). The key is checked at start-up and again after every configuration
/// reload and every change of the key file; the result is logged and never stops the gateway. A change needs no restart.
/// </summary>
public sealed class LicenseConfiguration
{
    /// <summary>
    /// Gets or sets the path of the licence key file; a relative path is resolved against the content root. Empty means
    /// <c>license.key</c> in the content root.
    /// </summary>
    public string? KeyFile { get; set; }
}
