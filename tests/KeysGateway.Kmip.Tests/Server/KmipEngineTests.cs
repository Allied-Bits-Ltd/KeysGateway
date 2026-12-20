using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

public sealed class KmipEngineTests
{
    private static readonly byte[] Key256 = [.. Enumerable.Range(0, 32).Select(i => (byte)(i * 7))];

    [Fact]
    public async Task Pg_tde_sequence_register_locate_get_with_attributes_returns_identical_key()
    {
        using KmipTestHost host = new();

        // 1. Register
        TtlvItem reg = await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("pg_tde_principal_key_1", Key256)]));
        TtlvItem regItem = Assert.Single(BatchItems(reg));
        Assert.Equal(KmipResultStatus.Success, Status(regItem));
        string uid = regItem.Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        Assert.Equal(1, reg.Find(KmipTag.ResponseHeader)!.Find(KmipTag.ProtocolVersion)!.Find(KmipTag.ProtocolVersionMajor)!.IntegerValue);
        Assert.Equal(4, reg.Find(KmipTag.ResponseHeader)!.Find(KmipTag.ProtocolVersion)!.Find(KmipTag.ProtocolVersionMinor)!.IntegerValue);

        // 2. Locate by name: exactly one hit, Located Items present in 1.4
        TtlvItem loc = await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("pg_tde_principal_key_1")]));
        TtlvItem locPayload = Assert.Single(BatchItems(loc)).Find(KmipTag.ResponsePayload)!;
        Assert.Equal(uid, Assert.Single(locPayload.FindAll(KmipTag.UniqueIdentifier)).TextValue);
        Assert.Equal(1, locPayload.Find(KmipTag.LocatedItems)!.IntegerValue);

        // 3. Get + Get Attributes(State) as one ordered batch, on a Pre-Active key
        TtlvItem batch = await host.SendAsync(Request(KmipVersion.V14,
        [
            Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid)),
            Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), TtlvItem.TextString(KmipTag.AttributeName, "State")),
        ]));
        IReadOnlyList<TtlvItem> items = BatchItems(batch);
        Assert.Equal(2, items.Count);
        Assert.All(items, i => Assert.Equal(KmipResultStatus.Success, Status(i)));
        Assert.Equal((uint)KmipOperation.Get, items[0].Find(KmipTag.Operation)!.EnumerationValue);

        TtlvItem keyBlock = items[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.SymmetricKey)!.Find(KmipTag.KeyBlock)!;
        Assert.Equal((uint)KmipKeyFormatType.Raw, keyBlock.Find(KmipTag.KeyFormatType)!.EnumerationValue);
        Assert.Equal(Key256, keyBlock.Find(KmipTag.KeyValue)!.Find(KmipTag.KeyMaterial)!.ByteStringValue.ToArray());
        Assert.Equal(256, keyBlock.Find(KmipTag.CryptographicLength)!.IntegerValue);

        TtlvItem attribute = Assert.Single(items[1].Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.Attribute));
        Assert.Equal("State", attribute.Find(KmipTag.AttributeName)!.TextValue);
        Assert.Equal((uint)KmipState.PreActive, attribute.Find(KmipTag.AttributeValue)!.EnumerationValue);
    }

    [Fact]
    public async Task Locate_for_an_unknown_name_returns_zero_items()
    {
        using KmipTestHost host = new();
        TtlvItem loc = await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("nope")]));
        TtlvItem item = Assert.Single(BatchItems(loc));
        Assert.Equal(KmipResultStatus.Success, Status(item));
        Assert.Empty(item.Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.UniqueIdentifier));
    }

    [Fact]
    public async Task Duplicate_name_is_refused_with_version_specific_reasons()
    {
        using KmipTestHost host = new();
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("dup", Key256)]));
        TtlvItem v14 = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("dup", Key256)]))));
        Assert.Equal(KmipResultStatus.OperationFailed, Status(v14));
        Assert.Equal(KmipResultReason.InvalidField, Reason(v14));

        TtlvItem v20 = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V20, [Register20("dup")]))));
        Assert.Equal(KmipResultReason.NonUniqueNameAttribute, Reason(v20));
    }

    [Fact]
    public async Task Kmip_20_register_and_get_attributes_use_the_2_0_model()
    {
        using KmipTestHost host = new();
        TtlvItem reg = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V20, [Register20("k20")]))));
        Assert.Equal(KmipResultStatus.Success, Status(reg));
        string uid = reg.Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;

        TtlvItem attrs = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V20,
        [
            Item(KmipOperation.GetAttributes,
                TtlvItem.TextString(KmipTag.UniqueIdentifier, uid),
                TtlvItem.Enumeration(KmipTag.AttributeReference, (uint)KmipTag.State),
                TtlvItem.Enumeration(KmipTag.AttributeReference, (uint)KmipTag.Name)),
        ]))));
        TtlvItem attributes = attrs.Find(KmipTag.ResponsePayload)!.Find(KmipTag.Attributes)!;
        Assert.Equal((uint)KmipState.PreActive, attributes.Find(KmipTag.State)!.EnumerationValue);
        Assert.Equal("k20", attributes.Find(KmipTag.Name)!.Find(KmipTag.NameValue)!.TextValue);
        Assert.Equal(2, attributes.Children.Count);
    }

    [Fact]
    public async Task Id_placeholder_links_register_and_get_in_one_batch()
    {
        using KmipTestHost host = new();
        TtlvItem response = await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("ph", Key256), Item(KmipOperation.Get)]));
        IReadOnlyList<TtlvItem> items = BatchItems(response);
        Assert.All(items, i => Assert.Equal(KmipResultStatus.Success, Status(i)));
        Assert.Equal(
            items[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue,
            items[1].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue);
    }

    [Fact]
    public async Task Locates_without_a_name_filter_are_limited_per_request()
    {
        // Each one verifies every document of the namespace; a batch must not multiply that 64 times.
        using KmipTestHost host = new();
        TtlvItem cont = TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Continue);
        TtlvItem[] items = [.. Enumerable.Range(0, LocateHandler.MaxIndexLocatesPerRequest + 1).Select(_ => Item(KmipOperation.Locate)), PgTdeLocate("named")];
        IReadOnlyList<TtlvItem> results = BatchItems(await host.SendAsync(Request(KmipVersion.V14, items, [cont])));
        Assert.Equal(items.Length, results.Count);
        Assert.All(results.Take(LocateHandler.MaxIndexLocatesPerRequest), r => Assert.Equal(KmipResultStatus.Success, Status(r)));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(results[LocateHandler.MaxIndexLocatesPerRequest]));
        Assert.Equal(KmipResultStatus.Success, Status(results[^1])); // a Locate by name is not counted
    }

    [Fact]
    public async Task A_failed_item_leaves_the_id_placeholder_unchanged_as_the_spec_says()
    {
        // KMIP 2.1 section 6.1: only an operation that succeeds copies its Unique Identifier into the ID Placeholder.
        using KmipTestHost host = new();
        TtlvItem cont = TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Continue);
        IReadOnlyList<TtlvItem> items = BatchItems(await host.SendAsync(Request(KmipVersion.V14,
            [PgTdeRegister("ph1", Key256), PgTdeRegister("ph1", Key256), Item(KmipOperation.Get)], [cont])));
        Assert.Equal(3, items.Count);
        Assert.Equal(KmipResultStatus.Success, Status(items[0]));
        Assert.NotEqual(KmipResultStatus.Success, Status(items[1])); // the name is taken
        Assert.Equal(KmipResultStatus.Success, Status(items[2]));
        Assert.Equal(
            items[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue,
            items[2].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue);
    }

    [Fact]
    public async Task Stop_option_stops_after_the_first_failure_and_continue_processes_all()
    {
        using KmipTestHost host = new();
        TtlvItem[] items = [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, ObjectId.New().Value)), PgTdeLocate("x")];
        Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, items))));
        TtlvItem cont = TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Continue);
        IReadOnlyList<TtlvItem> both = BatchItems(await host.SendAsync(Request(KmipVersion.V14, items, [cont])));
        Assert.Equal(2, both.Count);
        Assert.Equal(KmipResultReason.ItemNotFound, Reason(both[0]));
        Assert.Equal(KmipResultStatus.Success, Status(both[1]));
    }

    [Fact]
    public async Task Undo_async_and_header_credentials_are_refused_not_ignored()
    {
        using KmipTestHost host = new();
        TtlvItem[] header =
        [
            TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, (uint)KmipBatchErrorContinuationOption.Undo),
        ];
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")], header))))));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")],
            [TtlvItem.Boolean(KmipTag.AsynchronousIndicator, true)]))))));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("x")],
            [TtlvItem.Structure(KmipTag.Authentication, TtlvItem.Structure(KmipTag.Credential))]))))));
    }

    [Fact]
    public async Task Unknown_client_gets_permission_denied_for_every_item()
    {
        using KmipTestHost host = new();
        KmipConnectionContext unknown = new(null, "127.0.0.1:2");
        IReadOnlyList<TtlvItem> items = BatchItems(await host.SendAsync(
            Request(KmipVersion.V14, [PgTdeLocate("x"), PgTdeRegister("y", Key256)], [TtlvItem.Enumeration(KmipTag.BatchErrorContinuationOption, 1)]),
            unknown));
        Assert.Equal(2, items.Count);
        Assert.All(items, i => Assert.Equal(KmipResultReason.PermissionDenied, Reason(i)));
    }

    [Fact]
    public async Task Missing_permission_is_permission_denied()
    {
        using KmipTestHost host = new(GatewayPermissions.Locate);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("p", Key256)]))))));
    }

    [Fact]
    public async Task Unsupported_operation_is_reported_as_such()
    {
        using KmipTestHost host = new();
        TtlvItem item = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Check, TtlvItem.TextString(KmipTag.UniqueIdentifier, "x"))]))));
        Assert.Equal(KmipResultReason.OperationNotSupported, Reason(item));
        Assert.Equal((uint)KmipOperation.Check, item.Find(KmipTag.Operation)!.EnumerationValue);
    }

    [Theory]
    [InlineData(1, 5, 1, 4)]
    [InlineData(1, 0, 1, 0)]
    [InlineData(2, 1, 2, 0)]
    public async Task Version_negotiation(int major, int minor, int expectedMajor, int expectedMinor)
    {
        using KmipTestHost host = new();
        TtlvItem response = await host.SendAsync(Request(new KmipVersion(major, minor), [Item(KmipOperation.Locate, TtlvItem.Integer(KmipTag.MaximumItems, 1))]));
        TtlvItem pv = response.Find(KmipTag.ResponseHeader)!.Find(KmipTag.ProtocolVersion)!;
        Assert.Equal(expectedMajor, pv.Find(KmipTag.ProtocolVersionMajor)!.IntegerValue);
        Assert.Equal(expectedMinor, pv.Find(KmipTag.ProtocolVersionMinor)!.IntegerValue);
        Assert.Equal(KmipResultStatus.Success, Status(Assert.Single(BatchItems(response))));
    }

    [Fact]
    public async Task Unsupported_major_version_is_refused()
    {
        using KmipTestHost host = new();
        TtlvItem item = Assert.Single(BatchItems(await host.SendAsync(Request(new KmipVersion(3, 0), [PgTdeLocate("x")]))));
        Assert.Equal(KmipResultReason.UnsupportedProtocolVersion, Reason(item));
    }

    [Fact]
    public async Task Malformed_ttlv_yields_an_invalid_message_response()
    {
        using KmipTestHost host = new();
        byte[] response = await host.Engine.ProcessAsync(new byte[] { 0x42, 0x00, 0x78, 0x01, 0, 0, 0, 8, 1, 2 }, host.Connection, TestContext.Current.CancellationToken);
        TtlvItem item = Assert.Single(BatchItems(TtlvReader.ReadMessage(response)));
        Assert.Equal(KmipResultReason.InvalidMessage, Reason(item));
    }

    [Fact]
    public async Task Batch_count_mismatch_is_invalid_message()
    {
        using KmipTestHost host = new();
        TtlvItem request = Request(KmipVersion.V14, [PgTdeLocate("x")]);
        TtlvItem header = request.Find(KmipTag.RequestHeader)!;
        TtlvItem badHeader = TtlvItem.Structure(KmipTag.RequestHeader, header.Children.Select(c => c.Tag == KmipTag.BatchCount ? TtlvItem.Integer(KmipTag.BatchCount, 2) : c));
        TtlvItem bad = TtlvItem.Structure(KmipTag.RequestMessage, request.Children.Select(c => c.Tag == KmipTag.RequestHeader ? badHeader : c));
        Assert.Equal(KmipResultReason.InvalidMessage, Reason(Assert.Single(BatchItems(await host.SendAsync(bad)))));
    }

    [Fact]
    public async Task Maximum_response_size_is_enforced()
    {
        using KmipTestHost host = new();
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("big", Key256)]));
        string uid = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate("big")])))).Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        TtlvItem item = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14,
            [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid))],
            [TtlvItem.Integer(KmipTag.MaximumResponseSize, 64)]))));
        Assert.Equal(KmipResultReason.ResponseTooLarge, Reason(item));
        Assert.Null(item.Find(KmipTag.ResponsePayload));
    }

    [Fact]
    public async Task Unsupported_attributes_and_objects_are_refused_not_dropped()
    {
        using KmipTestHost host = new();
        TtlvItem withDeactivation = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Process Start Date", TtlvItem.DateTime(KmipTag.ProcessStartDate, 0))),
            RawKeyBlock(Key256));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [withDeactivation]))))));

        TtlvItem readOnly = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("State", TtlvItem.Enumeration(KmipTag.State, 2))),
            RawKeyBlock(Key256));
        Assert.Equal(KmipResultReason.InvalidField, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [readOnly]))))));

        TtlvItem certificate = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.Certificate),
            TtlvItem.Structure(KmipTag.Certificate));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [certificate]))))));
    }

    [Fact]
    public async Task Custom_and_informational_attributes_are_preserved_and_returned()
    {
        using KmipTestHost host = new();
        TtlvItem register = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
            TtlvItem.Structure(
                KmipTag.TemplateAttribute,
                Attr1("x-owner", TtlvItem.TextString(KmipTag.AttributeValue, "team-a")),
                Attr1("Contact Information", TtlvItem.TextString(KmipTag.ContactInformation, "ops@example.test"))),
            RawKeyBlock(Key256));
        string uid = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [register])))).Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        TtlvItem payload = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14,
            [Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid))])))).Find(KmipTag.ResponsePayload)!;
        Dictionary<string, TtlvItem> attrs = payload.FindAll(KmipTag.Attribute).ToDictionary(a => a.Find(KmipTag.AttributeName)!.TextValue, a => a.Find(KmipTag.AttributeValue)!);
        Assert.Equal("team-a", attrs["x-owner"].TextValue);
        Assert.Equal("ops@example.test", attrs["Contact Information"].TextValue);
        Assert.Equal(uid, attrs["Unique Identifier"].TextValue);
        Assert.Contains("Initial Date", attrs.Keys);
    }

    [Fact]
    public async Task Secret_data_and_opaque_objects_round_trip()
    {
        using KmipTestHost host = new();
        TtlvItem secret = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SecretData),
            TtlvItem.Structure(KmipTag.TemplateAttribute, Attr1("Name", NameValue("pw"))),
            TtlvItem.Structure(
                KmipTag.SecretData,
                TtlvItem.Enumeration(KmipTag.SecretDataType, 1),
                TtlvItem.Structure(
                    KmipTag.KeyBlock,
                    TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)KmipKeyFormatType.Opaque),
                    TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, "s3cret"u8)))));
        string uid = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [secret])))).Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        TtlvItem got = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid))]))));
        TtlvItem secretData = got.Find(KmipTag.ResponsePayload)!.Find(KmipTag.SecretData)!;
        Assert.Equal("s3cret"u8.ToArray(), secretData.Find(KmipTag.KeyBlock)!.Find(KmipTag.KeyValue)!.Find(KmipTag.KeyMaterial)!.ByteStringValue.ToArray());

        TtlvItem opaque = Item(
            KmipOperation.Register,
            TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.OpaqueObject),
            TtlvItem.Structure(KmipTag.OpaqueObject, TtlvItem.Enumeration(KmipTag.OpaqueDataType, 0x80000001), TtlvItem.ByteString(KmipTag.OpaqueDataValue, [9, 9])));
        string uid2 = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [opaque])))).Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
        TtlvItem got2 = Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.Get, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid2))]))));
        TtlvItem obj = got2.Find(KmipTag.ResponsePayload)!.Find(KmipTag.OpaqueObject)!;
        Assert.Equal(0x80000001u, obj.Find(KmipTag.OpaqueDataType)!.EnumerationValue);
        Assert.Equal(new byte[] { 9, 9 }, obj.Find(KmipTag.OpaqueDataValue)!.ByteStringValue.ToArray());
    }

    [Fact]
    public async Task Wrong_field_type_is_invalid_field_not_a_crash()
    {
        using KmipTestHost host = new();
        TtlvItem bad = Item(KmipOperation.Locate, TtlvItem.TextString(KmipTag.MaximumItems, "ten"));
        Assert.Equal(KmipResultReason.InvalidField, Reason(Assert.Single(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [bad]))))));
    }

    [Fact]
    public async Task Response_never_echoes_request_secrets_in_error_messages()
    {
        using KmipTestHost host = new();
        byte[] secret = "TOPSECRETKEYMATERIAL-0123456789A"u8.ToArray();
        await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("s", secret)]));
        byte[] response = await host.Engine.ProcessAsync(
            TtlvWriter.Encode(Request(KmipVersion.V14, [PgTdeRegister("s", secret)])), host.Connection, TestContext.Current.CancellationToken);
        Assert.DoesNotContain("TOPSECRET", System.Text.Encoding.Latin1.GetString(response), StringComparison.Ordinal);
    }

    private static TtlvItem Register20(string name) => Item(
        KmipOperation.Register,
        TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
        TtlvItem.Structure(
            KmipTag.Attributes,
            NameValue(name),
            TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, (uint)KmipCryptographicAlgorithm.AES),
            TtlvItem.Integer(KmipTag.CryptographicLength, 256),
            TtlvItem.Integer(KmipTag.CryptographicUsageMask, 12)),
        RawKeyBlock(Key256));
}
