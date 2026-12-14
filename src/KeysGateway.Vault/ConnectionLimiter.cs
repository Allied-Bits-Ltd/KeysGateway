using System.Net;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Vault.Translations;

using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Vault;

/// <summary>
/// Bounds the open connections of an HTTP listener, in all and per client address (an IPv6 address by its /64 network),
/// as Kestrel connection middleware. Without a per-address bound, one host without credentials could hold every
/// connection the listener allows and lock out all other clients and the health probes.
/// </summary>
/// <remarks>
/// <para>Add <see cref="Apply"/> with <c>ListenOptions.Use</c> before <c>UseHttps</c>, so that an excess connection is
/// closed before its TLS handshake costs anything. A refused connection is closed at once; it does not wait.</para>
/// <para>Refusals are logged once per address, reason and 10 seconds, with the number of further refusals reported
/// when the next one is logged or when the 10 seconds are over: one warning per refused connection would let a flood
/// fill the log. Beyond 100 addresses in 10 seconds, further addresses share one log line and count
/// (<see cref="RefusalThrottle.ManyClients"/>).</para>
/// </remarks>
public sealed class ConnectionLimiter
{
    /// <summary>The refusal reason when the listener has <see cref="MaxConnections"/> open connections.</summary>
    public const string ConnectionLimitReason = "connection-limit"; // fixed text: reason code

    /// <summary>The refusal reason when the client address has <see cref="MaxConnectionsPerAddress"/> open connections.</summary>
    public const string AddressLimitReason = "address-limit"; // fixed text: reason code

    private readonly Dictionary<string, int> open = new(StringComparer.Ordinal);
    private readonly RefusalThrottle refusals;
    private readonly ILogger logger;
    private int total;

    /// <summary>Initializes a new instance of the <see cref="ConnectionLimiter"/> class.</summary>
    /// <param name="listener">The name of the listener in log events, for example <c>vault</c> or <c>health</c>.</param>
    /// <param name="maxConnections">How many connections may be open at once (at least 1).</param>
    /// <param name="maxConnectionsPerAddress">How many of them one client address may hold (at least 1).</param>
    /// <param name="logger">The logger, or <see langword="null"/> for none.</param>
    public ConnectionLimiter(string listener, int maxConnections, int maxConnectionsPerAddress, ILogger? logger = null)
        : this(listener, maxConnections, maxConnectionsPerAddress, logger, TimeSpan.FromSeconds(10))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ConnectionLimiter"/> class with a given refusal-log interval; for tests.</summary>
    /// <param name="listener">The name of the listener in log events.</param>
    /// <param name="maxConnections">How many connections may be open at once (at least 1).</param>
    /// <param name="maxConnectionsPerAddress">How many of them one client address may hold (at least 1).</param>
    /// <param name="logger">The logger, or <see langword="null"/> for none.</param>
    /// <param name="refusalInterval">How long after a logged refusal further refusals of the same address are only counted.</param>
    internal ConnectionLimiter(string listener, int maxConnections, int maxConnectionsPerAddress, ILogger? logger, TimeSpan refusalInterval)
    {
        ArgumentException.ThrowIfNullOrEmpty(listener);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConnections, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConnectionsPerAddress, 1);
        Listener = listener;
        MaxConnections = maxConnections;
        MaxConnectionsPerAddress = maxConnectionsPerAddress;
        this.logger = logger ?? NullLogger.Instance;
        refusals = new RefusalThrottle(refusalInterval);
    }

    /// <summary>Gets the name of the listener in log events.</summary>
    public string Listener { get; }

    /// <summary>Gets how many connections may be open at once.</summary>
    public int MaxConnections { get; }

    /// <summary>Gets how many connections one client address (IPv6: one /64 network) may hold.</summary>
    public int MaxConnectionsPerAddress { get; }

    /// <summary>Gets the number of open connections.</summary>
    public int OpenConnections => Volatile.Read(ref total);

    /// <summary>The connection middleware: refuses a connection over a limit, and counts the others while they are open.</summary>
    /// <param name="next">The next middleware.</param>
    /// <returns>The middleware.</returns>
    public ConnectionDelegate Apply(ConnectionDelegate next)
    {
        ArgumentNullException.ThrowIfNull(next);
        return async connection =>
        {
            if (!TryAcquire((connection.RemoteEndPoint as IPEndPoint)?.Address, out string key))
            {
                // Closed before anything is read: no TLS handshake, no request parsing.
                await connection.Transport.Output.CompleteAsync().ConfigureAwait(false);
                return;
            }

            try
            {
                await next(connection).ConfigureAwait(false);
            }
            finally
            {
                Release(key);
            }
        };
    }

    /// <summary>Takes a connection slot for a client address.</summary>
    /// <param name="address">The remote address, or <see langword="null"/> when unknown.</param>
    /// <param name="key">The address key under which the slot is counted; pass it to <see cref="Release"/>.</param>
    /// <returns><see langword="true"/> if the connection may proceed.</returns>
    internal bool TryAcquire(IPAddress? address, out string key)
    {
        key = ClientAddress.Key(address);
        string? reason = null;
        int limit = 0;
        int fromAddress;
        int all;
        lock (open)
        {
            open.TryGetValue(key, out fromAddress);
            if (total >= MaxConnections)
            {
                (reason, limit) = (ConnectionLimitReason, MaxConnections);
            }
            else if (fromAddress >= MaxConnectionsPerAddress)
            {
                (reason, limit) = (AddressLimitReason, MaxConnectionsPerAddress);
            }
            else
            {
                open[key] = ++fromAddress;
                total++;
            }

            all = total;
        }

        ReportEnded();
        if (reason is null)
        {
            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogVaultConnectionAccepted(Listener, key, fromAddress, all);
            }

            return true;
        }

        if (refusals.TryRecord(reason + "|" + key, new Refused(key, reason), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogVaultConnectionsRefusedCount(suppressed, Listener, overflow ? RefusalThrottle.ManyClients : key, reason);
            }

            logger.LogVaultConnectionRefused(Listener, key, reason, limit, (int)refusals.Interval.TotalSeconds);
        }

        return false;
    }

    /// <summary>Gives back a slot taken by <see cref="TryAcquire"/>.</summary>
    /// <param name="key">The key that <see cref="TryAcquire"/> returned.</param>
    internal void Release(string key)
    {
        lock (open)
        {
            total--;
            if (open.TryGetValue(key, out int count))
            {
                if (count <= 1)
                {
                    open.Remove(key);
                }
                else
                {
                    open[key] = count - 1;
                }
            }
        }
    }

    // Reports the refusals of addresses that went quiet: a flood followed by silence still shows its size in the log.
    private void ReportEnded()
    {
        foreach ((object subject, int count, bool overflow) in refusals.TakeEnded())
        {
            Refused refused = (Refused)subject;
            logger.LogVaultConnectionsRefusedCount(count, Listener, overflow ? RefusalThrottle.ManyClients : refused.Key, refused.Reason);
        }
    }

    private sealed record Refused(string Key, string Reason);
}
