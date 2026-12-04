using System.Security.Cryptography;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>Debug and Trace messages of the KMIP engine and handlers: present, and free of key material and passwords.</summary>
public sealed class KmipDebugTraceLoggingTests
{
    private const string Password = "correct-horse-battery-staple";
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(0x5A ^ (i * 7)))];
    private static readonly byte[] Pepper = RandomNumberGenerator.GetBytes(32);

    private static TtlvItem Auth(string user, string password) => TtlvItem.Structure(
        KmipTag.Authentication,
        TtlvItem.Structure(
            KmipTag.Credential,
            TtlvItem.Enumeration(KmipTag.CredentialType, (uint)KmipCredentialType.UsernameAndPassword),
            TtlvItem.Structure(KmipTag.CredentialValue, TtlvItem.TextString(KmipTag.Username, user), TtlvItem.TextString(KmipTag.Password, password))));

    [Fact]
    public async Task A_register_get_locate_sequence_is_traced_without_key_material_or_password()
    {
        using CollectingLoggerFactory logs = new();
        using KmipTestHost host = new(logs: logs);
        KmipConnectionContext connection = new(host.Connection.Principal, "127.0.0.1:7")
        {
            Credential = new KmipCredentialRequirement("sbb", KmipCredentialRequirement.Hash(Pepper, "sbb", Password), Pepper),
        };
        TtlvItem[] auth = [Auth("sbb", Password)];

        TtlvItem register = await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("traced-key", Key)], auth), connection);
        string uid = BatchItems(register)[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        await host.SendAsync(
            Request(
                KmipVersion.V14,
                [
                    Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid)),
                    Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.AttributeName, "State")),
                    PgTdeLocate("traced-key"),
                    Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, "no-such-object")),
                    Item(KmipOperation.Activate),
                ],
                auth),
            connection);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        HashSet<int> ids = [.. entries.Select(e => e.EventId)];
        int[] expected =
        [
            2101, 2105, 2106, 2107, 2108, 2120, 2121, 2124, 2125, // engine
            2202, 2203, 2204, 2205, 2207, 2220, 2221, // handlers
            3112, // header credential accepted
        ];
        Assert.All(expected, id => Assert.Contains(id, ids));

        CollectingLoggerFactory.LogEntry received = entries.First(e => e.EventId == 2101);
        Assert.Equal(LogLevel.Debug, received.Level);
        Assert.Contains("version 1.4", received.Message, StringComparison.Ordinal);
        Assert.Contains("Register", received.Message, StringComparison.Ordinal);
        Assert.Contains("pg-tde-1", received.Message, StringComparison.Ordinal);

        CollectingLoggerFactory.LogEntry failed = entries.Single(e => e.EventId == 2106);
        Assert.Contains("ItemNotFound", failed.Message, StringComparison.Ordinal);
        Assert.Contains(entries, e => e.EventId == 2107 && e.Message.Contains("item 4", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 2205 && e.Message.Contains("1 objects match", StringComparison.Ordinal));

        CollectingLoggerFactory.LogEntry structure = entries.First(e => e.EventId == 2120);
        Assert.Equal(LogLevel.Trace, structure.Level);
        Assert.Contains("Operation:Enumeration=Register", structure.Message, StringComparison.Ordinal);
        Assert.Contains("KeyBlock:Structure[", structure.Message, StringComparison.Ordinal);
        Assert.Contains("CredentialValue:Structure[", structure.Message, StringComparison.Ordinal);
        Assert.Contains(entries, e => e.EventId == 2121 && e.Message.Contains("KeyBlock:Structure[", StringComparison.Ordinal));

        AssertNoSecrets(entries);
    }

    [Fact]
    public async Task Refusals_name_their_reason()
    {
        using CollectingLoggerFactory logs = new();
        using KmipTestHost host = new(logs: logs);

        // A header credential that the rule does not expect, an unsupported version, and a header that does not match its batch.
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")], [Auth("sbb", Password)]));
        await host.SendAsync(Request(new KmipVersion(3, 0), [PgTdeLocate("x")]));
        await host.SendAsync(Request(new KmipVersion(1, 9), [PgTdeLocate("x")]));
        TtlvItem mismatch = TtlvItem.Structure(
            KmipTag.RequestMessage,
            TtlvItem.Structure(
                KmipTag.RequestHeader,
                TtlvItem.Structure(KmipTag.ProtocolVersion, TtlvItem.Integer(KmipTag.ProtocolVersionMajor, 1), TtlvItem.Integer(KmipTag.ProtocolVersionMinor, 4)),
                TtlvItem.Integer(KmipTag.BatchCount, 2)),
            PgTdeLocate("x"));
        await host.SendAsync(mismatch);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        Assert.Contains(entries, e => e.EventId == 3113 && e.Level == LogLevel.Debug);
        Assert.Contains(entries, e => e.EventId == 2110 && e.Message.Contains("FeatureNotSupported", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 2103 && e.Message.Contains("3.0", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 2102 && e.Message.Contains("1.9", StringComparison.Ordinal) && e.Message.Contains("1.4", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 2104 && e.Message.Contains("InvalidMessage", StringComparison.Ordinal));
        AssertNoSecrets(entries);
    }

    [Fact]
    public async Task A_malformed_message_is_traced_with_its_offset_and_tag()
    {
        using CollectingLoggerFactory logs = new();
        using KmipTestHost host = new(logs: logs);
        byte[] encoded = TtlvWriter.Encode(Request(KmipVersion.V14, [PgTdeRegister("broken", Key)]));
        int operation = encoded.AsSpan().IndexOf(Convert.FromHexString("42005C05"));
        encoded[operation + 3] = 0x0F; // an unknown item type inside the tree

        await host.Engine.ProcessAsync(encoded, host.Connection, TestContext.Current.CancellationToken);

        CollectingLoggerFactory.LogEntry entry = Assert.Single(logs.Entries, e => e.EventId == 2122);
        Assert.Equal(LogLevel.Trace, entry.Level);
        Assert.Contains("UnknownType", entry.Message, StringComparison.Ordinal);
        Assert.Contains($"offset {operation + 3}", entry.Message, StringComparison.Ordinal);
        Assert.Contains("item Operation", entry.Message, StringComparison.Ordinal);
        AssertNoSecrets(logs.Entries);
    }

    [Fact]
    public void The_structure_summary_shows_names_types_and_lengths_but_no_values()
    {
        TtlvItem request = Request(KmipVersion.V20, [PgTdeRegister("summary", Key)], [Auth("sbb", Password)]);

        string summary = TtlvSummary.Describe(request);

        Assert.StartsWith("RequestMessage:Structure{RequestHeader:Structure{ProtocolVersion:Structure{ProtocolVersionMajor:Integer=2 ", summary, StringComparison.Ordinal);
        Assert.Contains("Operation:Enumeration=Register", summary, StringComparison.Ordinal);
        Assert.Contains("CredentialType:Enumeration=UsernameAndPassword", summary, StringComparison.Ordinal);
        Assert.Contains("AttributeName:TextString[", summary, StringComparison.Ordinal);
        Assert.Contains("KeyBlock:Structure[", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("KeyMaterial", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Password:TextString", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Username:TextString", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("summary", summary, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, summary, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(Key), summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_structure_summary_is_bounded()
    {
        TtlvItem nested = TtlvItem.Integer(KmipTag.CryptographicLength, 1);
        for (int i = 0; i < 50; i++)
        {
            nested = TtlvItem.Structure(KmipTag.Attribute, nested);
        }

        Assert.DoesNotContain("CryptographicLength", TtlvSummary.Describe(nested), StringComparison.Ordinal);

        TtlvItem wide = TtlvItem.Structure(KmipTag.Attributes, Enumerable.Range(0, 1000).Select(i => TtlvItem.Integer(KmipTag.CryptographicLength, i)));
        string summary = TtlvSummary.Describe(wide);
        Assert.EndsWith($"(+{1001 - TtlvSummary.MaxItems})", summary, StringComparison.Ordinal);
        Assert.True(summary.Length < 40 * TtlvSummary.MaxItems);
    }

    private static void AssertNoSecrets(IReadOnlyList<CollectingLoggerFactory.LogEntry> entries)
    {
        string all = string.Join("\n", entries.Select(e => e.Message));
        Assert.DoesNotContain(Convert.ToHexString(Key), all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(Key), all, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, all, StringComparison.Ordinal);
        Assert.DoesNotContain(BitConverter.ToString(Key), all, StringComparison.OrdinalIgnoreCase);
    }
}
