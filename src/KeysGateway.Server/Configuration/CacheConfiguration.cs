namespace KeysGateway.Server.Configuration;

/// <summary>Caching (<c>KeysGateway:Cache</c>).</summary>
public sealed class CacheConfiguration
{
    /// <summary>
    /// Gets or sets how long decrypted material stays in memory: 0 (default, off) to 300 seconds. It absorbs
    /// bursts and short KEK outages at the cost of plaintext held in process memory for that long.
    /// </summary>
    public TimeSpan PlaintextTtl { get; set; } = TimeSpan.Zero;

    /// <summary>
    /// Gets or sets how long an unwrapped Transit key version stays in memory: 15 minutes by default, 0 (off) to
    /// 24 hours. The key document is still read fresh for every request, so a rotation or a raised minimum decryption
    /// version applies at once.
    /// </summary>
    public TimeSpan TransitKeyTtl { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Gets or sets the most Transit key versions held in memory: 10,000 by default, 0 (off) to 1,000,000.</summary>
    public int TransitKeyCapacity { get; set; } = 10_000;
}
