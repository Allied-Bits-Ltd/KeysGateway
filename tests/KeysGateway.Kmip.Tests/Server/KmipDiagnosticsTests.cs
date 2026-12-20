using System.Diagnostics.Metrics;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.TestUtilities;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>Audit events, metrics and the per-principal rate limit of the KMIP engine.</summary>
public sealed class KmipDiagnosticsTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(0xA0 + i))];

    [Fact]
    public async Task A_client_chosen_identifier_is_not_copied_into_the_audit_line()
    {
        // The raw Unique Identifier (up to a message long, with any character) went
        // into an Information line for every batch item.
        using CollectingLoggerFactory logs = new();
        using KmipTestHost host = new(audit: new RequestAudit(logs));
        string forged = "x outcome=success detail=Success\n" + new string('A', 100_000);
        await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, forged))]));

        CollectingLoggerFactory.LogEntry audit = Assert.Single(logs.For(RequestAudit.Category));
        Assert.StartsWith("audit outcome=not_found ", audit.Message, StringComparison.Ordinal);
        Assert.EndsWith("target=\"(not an object identifier)\"", audit.Message, StringComparison.Ordinal);
        Assert.True(audit.Message.Length < 400);
        Assert.DoesNotContain('\n', audit.Message);
    }

    [Fact]
    public async Task Every_batch_item_gets_an_audit_event_without_key_material()
    {
        using CollectingLoggerFactory logs = new();
        using KmipTestHost host = new(audit: new RequestAudit(logs));

        TtlvItem register = await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("audited", Key)]));
        string uid = BatchItems(register)[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid))]));
        await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, "no-such-object"))]));
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("audited")]), new KmipConnectionContext(null, "10.0.0.9:4000"));

        IReadOnlyList<CollectingLoggerFactory.LogEntry> audit = logs.For(RequestAudit.Category);
        Assert.Equal(4, audit.Count);
        Assert.Contains("principal=pg-tde-1", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("operation=Register", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains($"target={uid}", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("outcome=success", audit[0].Message, StringComparison.Ordinal);
        Assert.Contains("operation=Get", audit[1].Message, StringComparison.Ordinal);
        Assert.Contains($"target={uid}", audit[1].Message, StringComparison.Ordinal);
        Assert.Contains("outcome=not_found", audit[2].Message, StringComparison.Ordinal);
        Assert.Contains("principal=\"(unmatched certificate)\"", audit[3].Message, StringComparison.Ordinal);
        Assert.Contains("remote=10.0.0.9:4000", audit[3].Message, StringComparison.Ordinal);
        Assert.Contains("outcome=denied", audit[3].Message, StringComparison.Ordinal);

        string all = string.Join("\n", logs.Entries.Select(e => e.Text));
        Assert.DoesNotContain(Convert.ToHexString(Key), all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(Key), all, StringComparison.Ordinal);
        Assert.DoesNotContain("audited", string.Join("\n", audit.Select(e => e.Message)), StringComparison.Ordinal); // names are not audit targets
    }

    [Fact]
    public async Task Requests_are_counted_by_operation_and_outcome()
    {
        List<(string Operation, string Outcome)> seen = [];
        using MeterListener listener = new();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter.Name == GatewayMetrics.MeterName && instrument.Name == "keysgateway.requests")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            Dictionary<string, object?> t = new(StringComparer.Ordinal);
            foreach (KeyValuePair<string, object?> tag in tags)
            {
                t[tag.Key] = tag.Value;
            }

            if (Equals(t["protocol"], "kmip"))
            {
                lock (seen)
                {
                    seen.Add(((string)t["operation"]!, (string)t["outcome"]!));
                }
            }
        });
        listener.Start();

        using KmipTestHost host = new();
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("counted", Key)]));
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("counted", Key)])); // duplicate name

        lock (seen)
        {
            Assert.Contains(("Register", RequestOutcome.Success), seen);
            Assert.Contains(("Register", RequestOutcome.Rejected), seen);
        }
    }

    [Fact]
    public async Task The_rate_limit_is_per_principal_and_answers_general_failure()
    {
        using CollectingLoggerFactory logs = new();
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 1);
        using KmipTestHost host = new(audit: new RequestAudit(logs), rateLimiter: limiter);

        TtlvItem first = await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]));
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(first)[0]));

        TtlvItem second = await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x"), PgTdeLocate("y")]));
        Assert.All(BatchItems(second), item =>
        {
            Assert.Equal(KmipResultReason.GeneralFailure, Reason(item));
            Assert.Contains("Rate limit", item.Find(KmipTag.ResultMessage)!.TextValue, StringComparison.Ordinal);
        });

        // Another client has its own bucket.
        KmipConnectionContext other = new(new GatewayPrincipal("pg-tde-2", host.NamespaceId, GatewayPermissions.DatabaseClient, "mtls"), "127.0.0.1:2");
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")]), other))[0]));

        // One audit event per refused message (not per item), so a refused client cannot multiply audit records.
        CollectingLoggerFactory.LogEntry limited = Assert.Single(logs.For(RequestAudit.Category), e => e.Message.Contains("outcome=rate_limited", StringComparison.Ordinal));
        Assert.Contains("(2 item(s))", limited.Message, StringComparison.Ordinal);
    }
}
