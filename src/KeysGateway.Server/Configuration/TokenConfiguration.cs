namespace KeysGateway.Server.Configuration;

/// <summary>A Vault token (only its keyed hash).</summary>
public sealed class TokenConfiguration
{
    /// <summary>Gets or sets the token name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets the token hash (from <c>KeysGateway.Server token create</c>).</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Gets or sets the namespace.</summary>
    public string Namespace { get; set; } = string.Empty;

    /// <summary>Gets the permissions; default DatabaseClient.</summary>
    public List<string> Permissions { get; } = [];

    /// <summary>Gets the mounts the token may use; empty for all mounts of its namespace.</summary>
    public List<string> Mounts { get; } = [];
}
