using System.Threading.RateLimiting;

using KeysGateway.Core.Translations;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// A per-principal token-bucket rate limit shared by both protocols. Each principal (KMIP client rule or
/// Vault token) has its own bucket; unauthenticated requests are bucketed by remote address. Requests over the limit
/// are refused at once (no queueing): KMIP answers General Failure, the Vault API answers 429 as Vault's rate-limit
/// quotas do.
/// </summary>
public sealed class PrincipalRateLimiter : IDisposable
{
    private readonly PartitionedRateLimiter<string> limiter;

    /// <summary>Initializes a new instance of the <see cref="PrincipalRateLimiter"/> class.</summary>
    /// <param name="permitsPerSecond">The sustained rate per principal (at least 1).</param>
    /// <param name="burst">The bucket size: how many requests may arrive at once (at least <paramref name="permitsPerSecond"/>).</param>
    public PrincipalRateLimiter(int permitsPerSecond, int burst)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(permitsPerSecond, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(burst, permitsPerSecond);
        PermitsPerSecond = permitsPerSecond;
        Burst = burst;
        TokenBucketRateLimiterOptions bucket = new()
        {
            TokenLimit = burst,
            TokensPerPeriod = permitsPerSecond,
            ReplenishmentPeriod = TimeSpan.FromSeconds(1),
            QueueLimit = 0,
            AutoReplenishment = true,
        };
        limiter = PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetTokenBucketLimiter(key, _ => bucket), StringComparer.Ordinal);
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

        if (Logger.IsEnabled(Microsoft.Extensions.Logging.LogLevel.Trace))
        {
            Logger.LogRateLimitPermitted(permits, principal ?? HostOf(remote), protocol);
        }

        return true;
    }

    /// <inheritdoc/>
    public void Dispose() => limiter.Dispose();

    // "10.0.0.5:51234" or "[::1]:51234" → the address without the ephemeral port.
    private static string HostOf(string? remote)
    {
        if (string.IsNullOrEmpty(remote))
        {
            return "?";
        }

        // A bare address (the Vault API passes one) is used whole: cutting at the last ':' would merge IPv6 and
        // IPv4-mapped addresses into a few shared buckets.
        if (System.Net.IPAddress.TryParse(remote, out System.Net.IPAddress? bare))
        {
            return bare.IsIPv4MappedToIPv6 ? bare.MapToIPv4().ToString() : bare.ToString();
        }

        if (System.Net.IPEndPoint.TryParse(remote, out System.Net.IPEndPoint? endpoint))
        {
            return endpoint.Address.IsIPv4MappedToIPv6 ? endpoint.Address.MapToIPv4().ToString() : endpoint.Address.ToString();
        }

        return remote;
    }
}
