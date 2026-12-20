using System.Threading.RateLimiting;

using KeysGateway.Core.Translations;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// A per-principal token-bucket rate limit shared by both protocols. Each principal (KMIP client rule or
/// Vault token) has its own bucket; unauthenticated requests are bucketed by remote address, and all unauthenticated
/// requests of a protocol also share one global bucket, so that a client with many addresses (an IPv6 /48 holds 65,536
/// /64 networks) cannot multiply its allowance. Requests over the limit are refused at once (no queueing): KMIP answers
/// General Failure, the Vault API answers 429 as Vault's rate-limit quotas do.
/// </summary>
public sealed class PrincipalRateLimiter : IDisposable
{
    /// <summary>How many times a principal's rate and burst all unauthenticated clients of a protocol share by default.</summary>
    public const int AnonymousFactor = 4;

    // The key of the bucket shared by all unauthenticated requests of a protocol is "<protocol>|anon-all"; the other keys
    // continue after the protocol with "p|" (a principal) or "anon|" (an address), so no other key can equal it.
    private const string AnonymousAll = "|anon-all"; // fixed text: internal bucket key

    private readonly PartitionedRateLimiter<string> limiter;
    private readonly TokenBucketRateLimiterOptions bucket;
    private readonly TokenBucketRateLimiterOptions anonymousBucket;

    /// <summary>
    /// Initializes a new instance of the <see cref="PrincipalRateLimiter"/> class. All unauthenticated requests of a
    /// protocol together get <see cref="AnonymousFactor"/> times the rate and burst of one principal.
    /// </summary>
    /// <param name="permitsPerSecond">The sustained rate per principal (at least 1).</param>
    /// <param name="burst">The bucket size: how many requests may arrive at once (at least <paramref name="permitsPerSecond"/>).</param>
    public PrincipalRateLimiter(int permitsPerSecond, int burst)
        : this(permitsPerSecond, burst, Times(permitsPerSecond, AnonymousFactor), Times(burst, AnonymousFactor))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="PrincipalRateLimiter"/> class with a given global bucket for unauthenticated requests.</summary>
    /// <param name="permitsPerSecond">The sustained rate per principal (at least 1).</param>
    /// <param name="burst">The bucket size: how many requests may arrive at once (at least <paramref name="permitsPerSecond"/>).</param>
    /// <param name="anonymousPermitsPerSecond">The sustained rate of all unauthenticated requests of a protocol together (at least 1).</param>
    /// <param name="anonymousBurst">The size of that bucket (at least <paramref name="anonymousPermitsPerSecond"/>).</param>
    public PrincipalRateLimiter(int permitsPerSecond, int burst, int anonymousPermitsPerSecond, int anonymousBurst)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(permitsPerSecond, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(burst, permitsPerSecond);
        ArgumentOutOfRangeException.ThrowIfLessThan(anonymousPermitsPerSecond, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(anonymousBurst, anonymousPermitsPerSecond);
        PermitsPerSecond = permitsPerSecond;
        Burst = burst;
        AnonymousPermitsPerSecond = anonymousPermitsPerSecond;
        AnonymousBurst = anonymousBurst;
        bucket = Bucket(permitsPerSecond, burst);
        anonymousBucket = Bucket(anonymousPermitsPerSecond, anonymousBurst);
        limiter = PartitionedRateLimiter.Create<string, string>(
            key => RateLimitPartition.GetTokenBucketLimiter(key, k => k.AsSpan(k.IndexOf('|', StringComparison.Ordinal)).SequenceEqual(AnonymousAll) ? anonymousBucket : bucket),
            StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <summary>Gets the sustained rate per principal.</summary>
    public int PermitsPerSecond { get; }

    /// <summary>Gets the bucket size.</summary>
    public int Burst { get; }

    /// <summary>Gets the sustained rate of all unauthenticated requests of a protocol together.</summary>
    public int AnonymousPermitsPerSecond { get; }

    /// <summary>Gets the size of the bucket that all unauthenticated requests of a protocol share.</summary>
    public int AnonymousBurst { get; }

    /// <summary>Takes one permit for a principal.</summary>
    /// <param name="protocol">The protocol, so that the two protocols have separate buckets.</param>
    /// <param name="principal">The principal identifier, or <see langword="null"/> when unauthenticated.</param>
    /// <param name="remote">The remote endpoint, used for unauthenticated requests.</param>
    /// <returns><see langword="true"/> if the request may proceed.</returns>
    public bool TryAcquire(string protocol, string? principal, string? remote) => TryAcquire(protocol, principal, remote, 1);

    /// <summary>Takes several permits at once, for example one per KMIP batch item; more than the burst is refused.</summary>
    /// <param name="protocol">The protocol.</param>
    /// <param name="principal">The principal identifier, or <see langword="null"/> when unauthenticated.</param>
    /// <param name="remote">The remote endpoint, used for unauthenticated requests.</param>
    /// <param name="permits">The number of permits (at least 1).</param>
    /// <returns><see langword="true"/> if the request may proceed.</returns>
    public bool TryAcquire(string protocol, string? principal, string? remote, int permits)
    {
        if (permits > Burst)
        {
            Logger.LogRateLimitOverBurst(permits, principal ?? HostOf(remote), protocol, Burst);
            return false;
        }

        string key = principal is null ? $"{protocol}|anon|{HostOf(remote)}" : $"{protocol}|p|{principal}";
        using RateLimitLease lease = limiter.AttemptAcquire(key, Math.Max(1, permits));
        if (!lease.IsAcquired)
        {
            Logger.LogRateLimitRefused(permits, principal ?? HostOf(remote), protocol, key, PermitsPerSecond, Burst);
            return false;
        }

        if (principal is null)
        {
            // Every unauthenticated client of the protocol also draws from one shared bucket: per-address buckets alone
            // give a client with many addresses one allowance per address.
            if (permits > AnonymousBurst)
            {
                Logger.LogRateLimitOverBurst(permits, HostOf(remote), protocol, AnonymousBurst);
                return false;
            }

            string shared = protocol + AnonymousAll;
            using RateLimitLease all = limiter.AttemptAcquire(shared, Math.Max(1, permits));
            if (!all.IsAcquired)
            {
                Logger.LogRateLimitRefused(permits, HostOf(remote), protocol, shared, AnonymousPermitsPerSecond, AnonymousBurst);
                return false;
            }
        }

        if (Logger.IsEnabled(Microsoft.Extensions.Logging.LogLevel.Trace))
        {
            Logger.LogRateLimitPermitted(permits, principal ?? HostOf(remote), protocol);
        }

        return true;
    }

    /// <inheritdoc/>
    public void Dispose() => limiter.Dispose();

    private static int Times(int value, int factor) => (int)Math.Min(int.MaxValue, (long)value * factor);

    private static TokenBucketRateLimiterOptions Bucket(int permitsPerSecond, int burst) => new()
    {
        TokenLimit = burst,
        TokensPerPeriod = permitsPerSecond,
        ReplenishmentPeriod = TimeSpan.FromSeconds(1),
        QueueLimit = 0,
        AutoReplenishment = true,
    };

    // "10.0.0.5:51234" or "[::1]:51234" → the address without the ephemeral port; an IPv6 address by its /64 network, so
    // that one host cannot get a bucket per address.
    private static string HostOf(string? remote) => ClientAddress.Key(remote);
}
