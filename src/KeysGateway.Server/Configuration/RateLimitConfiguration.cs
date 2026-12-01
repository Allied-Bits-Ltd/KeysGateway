namespace KeysGateway.Server.Configuration;

/// <summary>
/// The per-principal rate limit on both protocols (<c>KeysGateway:RateLimit</c>). Each KMIP client rule and Vault token
/// has its own token bucket; unauthenticated requests are bucketed by remote address. Set <see cref="PermitsPerSecond"/>
/// to 0 to disable it.
/// </summary>
public sealed class RateLimitConfiguration
{
    /// <summary>Gets or sets the sustained requests per second per principal (0 disables the limit).</summary>
    public int PermitsPerSecond { get; set; } = 50;

    /// <summary>Gets or sets how many requests may arrive at once (at least <see cref="PermitsPerSecond"/>).</summary>
    public int Burst { get; set; } = 100;
}
