namespace KeysGateway.Server.Configuration;

/// <summary>Caching (<c>KeysGateway:Cache</c>).</summary>
public sealed class CacheConfiguration
{
    /// <summary>
    /// Gets or sets how long decrypted material stays in memory: 0 (default, off) to 300 seconds. It absorbs
    /// bursts and short KEK outages at the cost of plaintext held in process memory for that long.
    /// </summary>
    public TimeSpan PlaintextTtl { get; set; } = TimeSpan.Zero;
}
