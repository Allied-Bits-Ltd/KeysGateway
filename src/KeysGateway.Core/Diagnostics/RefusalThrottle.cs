using System.Diagnostics;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// Lets one refusal per key (a client address or principal) and interval through to the audit trail and the warning
/// log, and counts the rest: refused requests and connections are cheap for a client to send, and one line for each
/// would let a client without credentials fill and rotate the log.
/// </summary>
/// <remarks>
/// A client with many addresses (an IPv6 /48 holds 65,536 /64 networks) would still get one line per address and
/// interval. So at most <c>maxRecordsPerInterval</c> keys are recorded per interval, and at most <c>maxKeys</c> keys
/// are remembered: beyond either bound, the refusals of further keys share one overflow key, which is recorded at most
/// once per interval and whose counts belong to many clients (<see cref="ManyClients"/>).
/// <para>
/// So that such a flood cannot hide a client for good, a key that fell to the overflow key is remembered (at most
/// <c>maxKeys / 10</c> of them, for two intervals after their last refusal), and a small reserved budget per interval
/// (<c>reservedRecordsPerInterval</c>) records such keys under their own name when they are refused again in a later
/// interval, after the shared budget is used up.
/// </para>
/// </remarks>
public sealed class RefusalThrottle
{
    /// <summary>What logs and audit events show as the client of counts that belong to the shared overflow key.</summary>
    public const string ManyClients = "(many clients)"; // fixed text: log and audit value

    private const string OverflowKey = "\0overflow"; // fixed text: internal key that no address or name can equal

    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);

    // Keys whose refusals fell to the overflow key, not yet recorded under their own name: the window in which they
    // first overflowed, and when they were last refused.
    private readonly Dictionary<string, (long Window, long Seen)> waiting = new(StringComparer.Ordinal);
    private readonly int maxKeys;
    private readonly int maxWaiting;
    private readonly int maxRecordsPerInterval;
    private readonly int reservedRecordsPerInterval;
    private long lastSweep = Stopwatch.GetTimestamp();
    private long lastWaitingSweep = Stopwatch.GetTimestamp();
    private long windowStart = Stopwatch.GetTimestamp();
    private int recordedInWindow;
    private int reservedInWindow;

    /// <summary>Initializes a new instance of the <see cref="RefusalThrottle"/> class.</summary>
    /// <param name="interval">How long after a recorded refusal further refusals of the same key are only counted.</param>
    /// <param name="maxKeys">How many keys are remembered at most; beyond that, further keys share one overflow key.</param>
    /// <param name="maxRecordsPerInterval">
    /// How many keys are recorded at most in one interval; beyond that, further keys share one overflow key until the
    /// interval is over.
    /// </param>
    /// <param name="reservedRecordsPerInterval">
    /// How many further keys are recorded at most in one interval once <paramref name="maxRecordsPerInterval"/> is used
    /// up: only keys whose refusals fell to the overflow key in an earlier interval, so that their address is named.
    /// </param>
    public RefusalThrottle(TimeSpan interval, int maxKeys = 10_000, int maxRecordsPerInterval = 100, int reservedRecordsPerInterval = 10)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxKeys, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxRecordsPerInterval, 1);
        ArgumentOutOfRangeException.ThrowIfNegative(reservedRecordsPerInterval);
        Interval = interval;
        this.maxKeys = maxKeys;
        maxWaiting = Math.Max(1, maxKeys / 10);
        this.maxRecordsPerInterval = maxRecordsPerInterval;
        this.reservedRecordsPerInterval = reservedRecordsPerInterval;
    }

    /// <summary>Gets how long after a recorded refusal further refusals of the same key are only counted.</summary>
    public TimeSpan Interval { get; }

    /// <summary>Gets how many keys that fell to the overflow key are remembered, waiting to be named; for tests.</summary>
    internal int WaitingCount
    {
        get
        {
            lock (entries)
            {
                return waiting.Count;
            }
        }
    }

    /// <summary>Decides whether a refusal is recorded.</summary>
    /// <param name="key">The key, for example the client address.</param>
    /// <param name="suppressed">When recorded: how many refusals of this key were not recorded since the last one.</param>
    /// <returns><see langword="true"/> if the refusal is recorded.</returns>
    public bool TryRecord(string key, out int suppressed) => TryRecord(key, null, out suppressed, out _);

    /// <summary>Decides whether a refusal is recorded, and remembers what to report for the refusals it leaves out.</summary>
    /// <param name="key">The key, for example the outcome and the client address.</param>
    /// <param name="subject">
    /// What <see cref="TakeEnded"/> returns for this key if refusals are left out and no later refusal of the key reports
    /// them; <see langword="null"/> if such counts need no report.
    /// </param>
    /// <param name="suppressed">When recorded: how many refusals of this key were not recorded since the last one.</param>
    /// <returns><see langword="true"/> if the refusal is recorded.</returns>
    public bool TryRecord(string key, object? subject, out int suppressed) => TryRecord(key, subject, out suppressed, out _);

    /// <summary>Decides whether a refusal is recorded, and says whether it fell to the overflow key of many clients.</summary>
    /// <param name="key">The key, for example the outcome and the client address.</param>
    /// <param name="subject">
    /// What <see cref="TakeEnded"/> returns for this key if refusals are left out and no later refusal of the key reports
    /// them; <see langword="null"/> if such counts need no report.
    /// </param>
    /// <param name="suppressed">
    /// When recorded: how many refusals were not recorded since the last record of this key, or, if
    /// <paramref name="overflow"/> is set, of the overflow key shared by many clients.
    /// </param>
    /// <param name="overflow">
    /// <see langword="true"/> if the refusal was counted under the overflow key: too many keys in this interval, or too
    /// many keys remembered. A <paramref name="suppressed"/> count then belongs to <see cref="ManyClients"/>, not to
    /// <paramref name="key"/>.
    /// </param>
    /// <returns><see langword="true"/> if the refusal is recorded.</returns>
    public bool TryRecord(string key, object? subject, out int suppressed, out bool overflow)
    {
        ArgumentNullException.ThrowIfNull(key);
        long now = Stopwatch.GetTimestamp();
        lock (entries)
        {
            if (Stopwatch.GetElapsedTime(windowStart, now) >= Interval)
            {
                windowStart = now;
                recordedInWindow = 0;
                reservedInWindow = 0;
            }

            if (entries.TryGetValue(key, out Entry? entry) && Stopwatch.GetElapsedTime(entry.Recorded, now) < Interval)
            {
                entry.Suppressed++;
                (suppressed, overflow) = (0, false);
                return false;
            }

            bool full = false;
            if (entry is null && entries.Count >= maxKeys)
            {
                // Bounded memory: drop keys whose interval is over and that have nothing left to report.
                foreach (string stale in entries.Where(e => e.Value.Suppressed == 0 && Stopwatch.GetElapsedTime(e.Value.Recorded, now) >= Interval).Select(e => e.Key).ToList())
                {
                    entries.Remove(stale);
                }

                full = entries.Count >= maxKeys;
            }

            bool reserved = false;
            if (!full && recordedInWindow >= maxRecordsPerInterval)
            {
                // The shared budget is used up. A key that a flood pushed into the overflow key in an earlier interval
                // may take the reserved budget, so that its address is named after all.
                reserved = reservedInWindow < reservedRecordsPerInterval && waiting.TryGetValue(key, out (long Window, long Seen) since) && since.Window != windowStart;
            }

            if (full || (recordedInWindow >= maxRecordsPerInterval && !reserved))
            {
                // A client that cycles through many addresses gets one record per interval for all of them, not one each.
                // A key whose own count is pending keeps it; TakeEnded reports it.
                overflow = true;
                Remember(key, entry, now);
                if (entries.TryGetValue(OverflowKey, out Entry? shared) && Stopwatch.GetElapsedTime(shared.Recorded, now) < Interval)
                {
                    shared.Suppressed++;
                    suppressed = 0;
                    return false;
                }

                suppressed = shared?.Suppressed ?? 0;
                entries[OverflowKey] = new Entry { Recorded = now, Subject = subject, Overflow = true };
                return true;
            }

            if (reserved)
            {
                reservedInWindow++;
            }
            else
            {
                recordedInWindow++;
            }

            waiting.Remove(key);
            (suppressed, overflow) = (entry?.Suppressed ?? 0, false);
            entries[key] = new Entry { Recorded = now, Subject = subject };
            return true;
        }
    }

    /// <summary>
    /// Takes the counts of keys whose interval is over and that had refusals left out, so that a burst followed by
    /// silence is still reported; keys whose interval is over are forgotten. Called after every request or connection;
    /// it looks at the table at most once per interval, so the cost stays bounded.
    /// </summary>
    /// <returns>The subjects given to <see cref="TryRecord(string, object?, out int, out bool)"/>, with the number left
    /// out, and whether the count belongs to the overflow key shared by many clients.</returns>
    public IReadOnlyList<(object Subject, int Suppressed, bool Overflow)> TakeEnded()
    {
        long now = Stopwatch.GetTimestamp();
        lock (entries)
        {
            if (Stopwatch.GetElapsedTime(lastSweep, now) < Interval)
            {
                return [];
            }

            lastSweep = now;
            List<(object Subject, int Suppressed, bool Overflow)> ended = [];
            foreach ((string key, Entry entry) in entries.Where(e => Stopwatch.GetElapsedTime(e.Value.Recorded, now) >= Interval).ToList())
            {
                if (entry.Suppressed > 0 && entry.Subject is not null)
                {
                    ended.Add((entry.Subject, entry.Suppressed, entry.Overflow));
                }

                entries.Remove(key);
            }

            DropStaleWaiting(now);
            return ended;
        }
    }

    // Called under the lock. Remembers a key whose refusal fell to the overflow key, unless it has a count of its own
    // pending (TakeEnded names it) or too many keys are waiting already.
    private void Remember(string key, Entry? entry, long now)
    {
        if (entry is { Suppressed: > 0 })
        {
            return;
        }

        if (waiting.TryGetValue(key, out (long Window, long Seen) since))
        {
            waiting[key] = (since.Window, now);
            return;
        }

        if (waiting.Count >= maxWaiting && Stopwatch.GetElapsedTime(lastWaitingSweep, now) >= Interval)
        {
            DropStaleWaiting(now);
        }

        if (waiting.Count < maxWaiting)
        {
            waiting[key] = (windowStart, now);
        }
    }

    // Called under the lock. Forgets waiting keys that were not refused for two intervals.
    private void DropStaleWaiting(long now)
    {
        lastWaitingSweep = now;
        foreach (string stale in waiting.Where(e => Stopwatch.GetElapsedTime(e.Value.Seen, now) >= 2 * Interval).Select(e => e.Key).ToList())
        {
            waiting.Remove(stale);
        }
    }

    private sealed class Entry
    {
        public long Recorded { get; init; }

        public int Suppressed { get; set; }

        public object? Subject { get; init; }

        public bool Overflow { get; init; }
    }
}
