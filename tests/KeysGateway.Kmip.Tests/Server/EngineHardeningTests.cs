using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using Microsoft.Extensions.Logging.Abstractions;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>Hardening tests for the KMIP engine and attribute handling: malformed headers, batch and response limits,
/// reserved and unbounded attributes, and rate limiting.</summary>
public sealed class EngineHardeningTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 7))];

    [Fact]
    public async Task A_header_field_of_the_wrong_type_gets_invalid_message_instead_of_an_exception()
    {
        using KmipTestHost host = new();
        TtlvItem request = Request(KmipVersion.V14, [PgTdeLocate("x")], [TtlvItem.TextString(KmipTag.BatchErrorContinuationOption, "continue")]);
        TtlvItem response = await host.SendAsync(request);
        Assert.Equal(KmipResultReason.InvalidMessage, Reason(Assert.Single(BatchItems(response))));
    }

    [Fact]
    public async Task A_criticality_indicator_of_the_wrong_type_fails_only_its_own_item()
    {
        // The type error used to escape the per-item handling and replace the whole
        // response with Invalid Message, after earlier items (here a Register) had run and been audited.
        using KmipTestHost host = new();
        TtlvItem extension = TtlvItem.Structure(
            KmipTag.MessageExtension,
            TtlvItem.TextString(KmipTag.VendorIdentification, "x"),
            TtlvItem.TextString(KmipTag.CriticalityIndicator, "yes"),
            TtlvItem.Structure(KmipTag.VendorExtension));
        TtlvItem second = PgTdeLocate("first");
        second = TtlvItem.Structure(KmipTag.BatchItem, [.. second.Children, extension]);
        TtlvItem response = await host.SendAsync(Request(
            KmipVersion.V14,
            [PgTdeRegister("first", Key), second],
            [TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Continue)]));

        IReadOnlyList<TtlvItem> items = BatchItems(response);
        Assert.Equal(2, items.Count);
        Assert.Equal(KmipResultStatus.Success, Status(items[0]));
        Assert.Equal(KmipResultReason.InvalidField, Reason(items[1]));
    }

    [Fact]
    public async Task Too_many_batch_items_are_refused()
    {
        using KmipTestHost host = new();
        TtlvItem response = await host.SendAsync(Request(KmipVersion.V14, [.. Enumerable.Repeat(PgTdeLocate("x"), 65)]));
        Assert.Equal(KmipResultReason.InvalidMessage, Reason(Assert.Single(BatchItems(response))));
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [.. Enumerable.Repeat(PgTdeLocate("x"), 64)])))[0]));
    }

    [Fact]
    public async Task A_batch_whose_responses_exceed_the_server_maximum_gets_response_too_large()
    {
        using KmipTestHost host = new(All);
        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("big", Key)])));
        KmipEngine engine = new(KmipHandlers.Create(host.Service), TtlvReaderOptions.Default, TimeProvider.System, NullLogger<KmipEngine>.Instance) { MaxResponseSize = 500 };
        TtlvItem get = Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid));
        byte[] response = await engine.ProcessAsync(TtlvWriter.Encode(Request(KmipVersion.V14, [get, get, get, get])), host.Connection, TestContext.Current.CancellationToken);
        Assert.Equal(KmipResultReason.ResponseTooLarge, Reason(Assert.Single(BatchItems(TtlvReader.Read(response)))));
    }

    [Fact]
    public async Task Revoke_without_a_payload_fails_its_item_and_keeps_earlier_results()
    {
        using KmipTestHost host = new(All);
        TtlvItem create = Item(KmipOperation.Create, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey), TtlvItem.Structure(
            KmipTag.TemplateAttribute,
            Attr1("Cryptographic Algorithm", TtlvItem.Enumeration(KmipTag.AttributeValue, 3)),
            Attr1("Cryptographic Length", TtlvItem.Integer(KmipTag.AttributeValue, 256))));
        TtlvItem revoke = TtlvItem.Structure(KmipTag.BatchItem, TtlvItem.Enumeration(KmipTag.Operation, (uint)KmipOperation.Revoke));
        TtlvItem response = await host.SendAsync(Request(KmipVersion.V14, [create, revoke], [TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Continue)]));
        IReadOnlyList<TtlvItem> items = BatchItems(response);
        Assert.Equal(KmipResultStatus.Success, Status(items[0]));
        Assert.NotNull(items[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)); // the client learns the new key's id
        Assert.Equal(KmipResultStatus.OperationFailed, Status(items[1]));
    }

    [Fact]
    public async Task Kmip_1x_attribute_instances_without_an_index_are_all_kept_and_duplicates_are_refused()
    {
        using KmipTestHost host = new(All);
        TtlvItem register = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Name", NameValue("multi")), Attr1("x-tag", TtlvItem.TextString(KmipTag.AttributeValue, "one")), Attr1("x-tag", TtlvItem.TextString(KmipTag.AttributeValue, "two"))),
            RawKeyBlock(Key));
        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [register])));
        TtlvItem attrs = await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), TtlvItem.TextString(KmipTag.AttributeName, "x-tag"))]));
        Assert.Equal(2, BatchItems(attrs)[0].Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.Attribute).Count());

        TtlvItem duplicate = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Cryptographic Length", TtlvItem.Integer(KmipTag.AttributeValue, 256)), Attr1("Cryptographic Length", TtlvItem.Integer(KmipTag.AttributeValue, 128))),
            RawKeyBlock(Key));
        Assert.Equal(KmipResultReason.InvalidField, Reason(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [duplicate])))[0]));
    }

    [Fact]
    public async Task Clients_cannot_set_the_reserved_x_kg_attributes_or_unbounded_custom_attributes()
    {
        using KmipTestHost host = new(All);
        TtlvItem forged = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1(KmipAttributes.MaterialDeletionDateAttribute, TtlvItem.DateTime(KmipTag.AttributeValue, DateTimeOffset.UnixEpoch))),
            RawKeyBlock(Key));
        Assert.Equal(KmipResultReason.InvalidField, Reason(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [forged])))[0])); // 1.4: reserved name

        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("plain", Key)])));
        TtlvItem add = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1(KmipAttributes.MaterialDeletionDateAttribute, TtlvItem.DateTime(KmipTag.AttributeValue, DateTimeOffset.UnixEpoch)));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [add])))[0]));

        TtlvItem huge = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1("x-big", TtlvItem.TextString(KmipTag.AttributeValue, new string('a', 5000))));
        Assert.Equal(KmipResultReason.InvalidField, Reason(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [huge])))[0]));
    }

    [Theory]
    [InlineData("x-KG-material-deletion-date")]
    [InlineData("X-kg-anything")]
    [InlineData("y-server-only")]
    public async Task Reserved_attribute_prefixes_are_refused_in_any_case(string name)
    {
        // The gateway's prefix was compared case-sensitively, and clients could set
        // "y-" attributes, which KMIP reserves for servers.
        using KmipTestHost host = new(All);
        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("case-" + name, Key)])));
        TtlvItem add = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1(name, TtlvItem.TextString(KmipTag.AttributeValue, "v")));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [add])))[0]));

        TtlvItem register = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1(name, TtlvItem.TextString(KmipTag.AttributeValue, "v"))),
            RawKeyBlock(Key));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [register])))[0]));

        TtlvItem custom = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1("x-mine", TtlvItem.TextString(KmipTag.AttributeValue, "v")));
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [custom])))[0]));
    }

    [Fact]
    public async Task Object_groups_per_object_are_bounded()
    {
        // Object Group is repeatable and was checked only for length.
        using KmipTestHost host = new(All);
        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("grouped", Key)])));
        KmipResultStatus last = KmipResultStatus.Success;
        int added = 0;
        while (last == KmipResultStatus.Success && added < 100)
        {
            TtlvItem add = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1("Object Group", TtlvItem.TextString(KmipTag.AttributeValue, "g" + added)));
            last = Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [add])))[0]);
            added++;
        }

        Assert.Equal(65, added); // 64 accepted, the 65th refused
        Assert.NotEqual(KmipResultStatus.Success, last);
    }

    [Theory]
    [InlineData(1, (uint)KmipCryptographicAlgorithm.AES)]
    [InlineData(33, (uint)KmipCryptographicAlgorithm.AES)]
    [InlineData(32, (uint)KmipCryptographicAlgorithm.RSA)]
    public async Task Register_refuses_symmetric_material_that_is_not_a_valid_key(int length, uint algorithm)
    {
        // Without a Cryptographic Length, any length was stored and later served as an AES key.
        using KmipTestHost host = new(All);
        TtlvItem register = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Cryptographic Usage Mask", TtlvItem.Integer(KmipTag.AttributeValue, 12))),
            TtlvItem.Structure(
                KmipTag.SymmetricKey,
                TtlvItem.Structure(
                    KmipTag.KeyBlock,
                    TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)KmipKeyFormatType.Raw),
                    TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, new byte[length])),
                    TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, algorithm))));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [register])))[0]));
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(15, false)]
    [InlineData(33, false)]
    [InlineData(4096, false)]
    [InlineData(16, true)]
    [InlineData(24, true)]
    [InlineData(32, true)]
    public async Task Register_without_an_algorithm_accepts_only_aes_key_lengths(int length, bool accepted)
    {
        // Without a Cryptographic Algorithm, material of any length was stored and later served as a key.
        using KmipTestHost host = new(All);
        TtlvItem register = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Cryptographic Usage Mask", TtlvItem.Integer(KmipTag.AttributeValue, 12))),
            TtlvItem.Structure(
                KmipTag.SymmetricKey,
                TtlvItem.Structure(
                    KmipTag.KeyBlock,
                    TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)KmipKeyFormatType.Raw),
                    TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, new byte[length])))));
        TtlvItem item = BatchItems(await host.SendAsync(Request(KmipVersion.V14, [register])))[0];
        if (accepted)
        {
            Assert.Equal(KmipResultStatus.Success, Status(item));
        }
        else
        {
            Assert.Equal(KmipResultReason.InvalidField, Reason(item));
        }
    }

    [Fact]
    public void The_rate_limiter_buckets_ipv6_by_64_network_and_maps_ipv4_mapped_addresses()
    {
        using PrincipalRateLimiter limiter = new(permitsPerSecond: 1, burst: 1);
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8::1"));
        Assert.False(limiter.TryAcquire("vault", null, "2001:db8::2")); // the same /64: one host, one bucket
        Assert.True(limiter.TryAcquire("vault", null, "2001:db8:0:1::1")); // another /64, another bucket
        Assert.True(limiter.TryAcquire("vault", null, "10.0.0.5"));
        Assert.False(limiter.TryAcquire("vault", null, "::ffff:10.0.0.5")); // the same client over a dual-stack listener
        Assert.False(limiter.TryAcquire("kmip", "p", null, permits: 2)); // more than the burst at once
    }

    private static string Uid(TtlvItem response) => BatchItems(response)[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
}
