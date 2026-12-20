using System.Globalization;

using KeysGateway.Core.Diagnostics;

namespace KeysGateway.Core.Tests;

/// <summary>The throttle that keeps refusals from filling the log and the audit trail.</summary>
public sealed class RefusalThrottleTests
{
    // The throttle runs on the system clock. The steps that must fall within one interval take microseconds, but a busy
    // machine can pause a test for far longer, so the intervals are long; the waits past an interval are always safe.
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan PastInterval = Interval + TimeSpan.FromMilliseconds(100);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_refusal_throttle_counts_what_it_leaves_out()
    {
        RefusalThrottle throttle = new(Interval);
        Assert.True(throttle.TryRecord("a", out int none));
        Assert.Equal(0, none);
        Assert.False(throttle.TryRecord("a", out _));
        Assert.False(throttle.TryRecord("a", out _));
        Assert.True(throttle.TryRecord("b", out _)); // keys are independent
        await Task.Delay(PastInterval, Ct);
        Assert.True(throttle.TryRecord("a", out int suppressed));
        Assert.Equal(2, suppressed);
    }

    [Fact]
    public async Task The_refusal_throttle_reports_ended_windows_at_most_once()
    {
        RefusalThrottle throttle = new(Interval);
        Assert.True(throttle.TryRecord("a", "subject-a", out _));
        Assert.False(throttle.TryRecord("a", "subject-a", out _));
        Assert.True(throttle.TryRecord("b", "subject-b", out _)); // nothing left out: nothing to report
        Assert.True(throttle.TryRecord("w", null, out _));
        Assert.False(throttle.TryRecord("w", null, out _)); // left out, but no report wanted
        Assert.Empty(throttle.TakeEnded()); // the window is not over yet
        await Task.Delay(PastInterval, Ct);
        (object subject, int count, bool overflow) = Assert.Single(throttle.TakeEnded());
        Assert.Equal(("subject-a", 1, false), ((string)subject, count, overflow));
        Assert.Empty(throttle.TakeEnded());
        Assert.True(throttle.TryRecord("a", "subject-a", out int again));
        Assert.Equal(0, again); // reported already
    }

    [Fact]
    public void Clients_beyond_the_throttle_bound_share_one_key_instead_of_wiping_it()
    {
        // Wiping the table at the bound let a client that cycles through addresses (an IPv6
        // /48 holds 65,536 /64 networks) get one record per address again.
        RefusalThrottle throttle = new(TimeSpan.FromMinutes(1), maxKeys: 3);
        int recorded = Enumerable.Range(0, 100).Count(i => throttle.TryRecord("client-" + i, out _));
        Assert.Equal(4, recorded); // three tracked clients and one shared record for all the others
        Assert.False(throttle.TryRecord("client-0", out _)); // the tracked ones were not forgotten
    }

    [Fact]
    public async Task Clients_from_many_networks_get_one_shared_record_per_interval_beyond_the_budget()
    {
        // The table holds 10,000 keys and forgets them after the interval, so one /48 cycling through its /64 networks
        // got 10,000 records per 10 seconds: 1,000 warnings a second.
        RefusalThrottle throttle = new(Interval);
        int recorded = 0;
        int shared = 0;
        for (int i = 0; i < 5_000; i++)
        {
            if (throttle.TryRecord("2001:db8:1:" + i.ToString("x", CultureInfo.InvariantCulture) + "::/64", null, out _, out bool overflow))
            {
                recorded++;
                shared += overflow ? 1 : 0;
            }
        }

        Assert.Equal(101, recorded); // 100 networks of their own and one record for all the others
        Assert.Equal(1, shared);
        Assert.False(throttle.TryRecord("2001:db8:1:0::/64", out _)); // the networks that got a record keep their count

        // The next interval gives the same bound, not another 10,000 records.
        await Task.Delay(PastInterval, Ct);
        int next = Enumerable.Range(5_000, 5_000).Count(i => throttle.TryRecord("2001:db8:1:" + i.ToString("x", CultureInfo.InvariantCulture) + "::/64", out _));
        Assert.Equal(101, next);
    }

    [Fact]
    public async Task Counts_of_the_shared_record_belong_to_many_clients()
    {
        RefusalThrottle throttle = new(Interval, maxRecordsPerInterval: 2);
        Assert.True(throttle.TryRecord("a", "subject-a", out _, out bool overflowA));
        Assert.True(throttle.TryRecord("b", "subject-b", out _, out _));
        Assert.False(overflowA);

        // Beyond the budget: one record for all further keys, the rest counted together.
        Assert.True(throttle.TryRecord("c", "subject-c", out int none, out bool overflowC));
        Assert.True(overflowC);
        Assert.Equal(0, none);
        Assert.False(throttle.TryRecord("d", "subject-d", out _, out bool overflowD));
        Assert.True(overflowD);
        Assert.False(throttle.TryRecord("e", "subject-e", out _, out _));
        Assert.False(throttle.TryRecord("a", "subject-a", out _, out bool overflowAgain)); // a tracked key keeps its own count
        Assert.False(overflowAgain);

        await Task.Delay(PastInterval, Ct);
        List<(object Subject, int Suppressed, bool Overflow)> ended = [.. throttle.TakeEnded().OrderBy(e => (string)e.Subject, StringComparer.Ordinal)];
        Assert.Equal([("subject-a", 1, false), ("subject-c", 2, true)], ended.Select(e => ((string)e.Subject, e.Suppressed, e.Overflow)));

        // A new interval has a new budget.
        Assert.True(throttle.TryRecord("f", "subject-f", out _, out bool overflowF));
        Assert.False(overflowF);
    }

    [Fact]
    public async Task A_client_hidden_among_many_clients_is_named_in_a_later_interval()
    {
        // A flood from many addresses uses up the budget at the start of every interval. A client whose refusals fell to
        // the shared record gets a record of its own in a later interval, from a small reserved budget.
        RefusalThrottle throttle = new(Interval, maxRecordsPerInterval: 5, reservedRecordsPerInterval: 1);
        Flood(throttle, 0);
        Assert.True(throttle.TryRecord("target", "subject-target", out _, out bool shared)); // the shared record of the interval
        Assert.True(shared);
        Assert.False(throttle.TryRecord("other", "subject-other", out _, out _));

        await Task.Delay(PastInterval, Ct);
        Flood(throttle, 100); // the next interval's budget goes to the flood again
        Assert.True(throttle.TryRecord("target", "subject-target", out int suppressed, out bool overflow));
        Assert.False(overflow); // named
        Assert.Equal(0, suppressed); // its earlier refusals were counted in the shared record
        Assert.False(throttle.TryRecord("target", "subject-target", out _, out bool counted)); // counted under its own key now
        Assert.False(counted);

        // The reserved budget is small: a second hidden client waits for a later interval.
        Assert.True(throttle.TryRecord("other", "subject-other", out _, out bool otherShared));
        Assert.True(otherShared);

        // A client that first fell to the shared record in this interval does not take the reserved budget at once.
        await Task.Delay(PastInterval, Ct);
        Flood(throttle, 200);
        Assert.True(throttle.TryRecord("new", "subject-new", out _, out bool newShared));
        Assert.True(newShared);
        Assert.True(throttle.TryRecord("other", "subject-other", out _, out bool otherNamed));
        Assert.False(otherNamed);
        Assert.False(throttle.TryRecord("new", "subject-new", out _, out bool stillShared));
        Assert.True(stillShared);
    }

    [Fact]
    public void The_clients_waiting_for_a_name_are_bounded()
    {
        // At most a tenth of maxKeys are remembered; the others are only counted.
        RefusalThrottle throttle = new(TimeSpan.FromMinutes(1), maxKeys: 100, maxRecordsPerInterval: 1);
        int recorded = Enumerable.Range(0, 10_000).Count(i => throttle.TryRecord("2001:db8:" + i.ToString("x", CultureInfo.InvariantCulture) + "::/64", out _));
        Assert.Equal(2, recorded); // one network of its own and the shared record
        Assert.Equal(10, throttle.WaitingCount);
    }

    private static void Flood(RefusalThrottle throttle, int first)
    {
        for (int i = first; i < first + 5; i++)
        {
            Assert.True(throttle.TryRecord("flood-" + i.ToString(CultureInfo.InvariantCulture), "flood", out _, out bool overflow));
            Assert.False(overflow);
        }
    }
}
