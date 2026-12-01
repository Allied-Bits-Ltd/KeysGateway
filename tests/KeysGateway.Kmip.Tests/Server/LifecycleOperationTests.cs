using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

public sealed class LifecycleOperationTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;

    private static TtlvItem Uid(string uid) => TtlvItem.TextString(KmipTag.UniqueIdentifier, uid);

    private static KmipTestHost Host() => new(All, new NamespaceOptions { AllowDestroy = true });

    private static TtlvItem CreateV14(string? name, int bits = 256)
    {
        List<TtlvItem> attrs =
        [
            Attr1("Cryptographic Algorithm", TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, (uint)KmipCryptographicAlgorithm.AES)),
            Attr1("Cryptographic Length", TtlvItem.Integer(KmipTag.CryptographicLength, bits)),
            Attr1("Cryptographic Usage Mask", TtlvItem.Integer(KmipTag.CryptographicUsageMask, 12)),
        ];
        if (name is not null)
        {
            attrs.Add(Attr1("Name", NameValue(name)));
        }

        return Item(KmipOperation.Create, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey), TtlvItem.Structure(KmipTag.TemplateAttribute, attrs));
    }

    private static async Task<TtlvItem> OneAsync(KmipTestHost host, KmipVersion version, TtlvItem item)
        => Assert.Single(BatchItems(await host.SendAsync(Request(version, [item]))));

    private static void AssertSuccess(TtlvItem item)
        => Assert.True(Status(item) == KmipResultStatus.Success, $"{Reason(item)}: {item.Find(KmipTag.ResultMessage)?.TextValue}");

    private static string UidOf(TtlvItem item) => item.Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;

    private static async Task<string> CreateAsync(KmipTestHost host, string? name)
    {
        TtlvItem created = await OneAsync(host, KmipVersion.V14, CreateV14(name));
        Assert.Equal(KmipResultStatus.Success, Status(created));
        return UidOf(created);
    }

    private static async Task<Dictionary<string, List<TtlvItem>>> AttributesV14Async(KmipTestHost host, string uid)
    {
        TtlvItem item = await OneAsync(host, KmipVersion.V14, Item(KmipOperation.GetAttributes, Uid(uid)));
        Dictionary<string, List<TtlvItem>> result = new(StringComparer.Ordinal);
        foreach (TtlvItem attr in item.Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.Attribute))
        {
            string name = attr.Find(KmipTag.AttributeName)!.TextValue;
            if (!result.TryGetValue(name, out List<TtlvItem>? list))
            {
                result[name] = list = [];
            }

            list.Add(attr.Find(KmipTag.AttributeValue)!);
        }

        return result;
    }

    private static async Task<int> LocateCountAsync(KmipTestHost host, string name)
        => BatchItems(await host.SendAsync(Request(KmipVersion.V14, [PgTdeLocate(name)])))[0].Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.UniqueIdentifier).Count();

    [Fact]
    public async Task Create_activate_get_revoke_destroy_over_kmip_14()
    {
        using KmipTestHost host = Host();
        TtlvItem created = await OneAsync(host, KmipVersion.V14, CreateV14("life"));
        Assert.Equal((uint)KmipObjectType.SymmetricKey, created.Find(KmipTag.ResponsePayload)!.Find(KmipTag.ObjectType)!.EnumerationValue);
        string uid = UidOf(created);

        TtlvItem get = await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Get, Uid(uid)));
        Assert.Equal(32, get.Find(KmipTag.ResponsePayload)!.Find(KmipTag.SymmetricKey)!.Find(KmipTag.KeyBlock)!.Find(KmipTag.KeyValue)!.Find(KmipTag.KeyMaterial)!.ByteStringValue.Length);

        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Activate, Uid(uid)))));
        Assert.Equal(KmipResultReason.IllegalOperation, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Activate, Uid(uid)))));
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Destroy, Uid(uid)))));

        TtlvItem revoke = Item(
            KmipOperation.Revoke,
            Uid(uid),
            TtlvItem.Structure(
                KmipTag.RevocationReason,
                TtlvItem.Enumeration(KmipTag.RevocationReasonCode, (uint)KmipRevocationReasonCode.CessationOfOperation),
                TtlvItem.TextString(KmipTag.RevocationMessage, "rotated")));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V14, revoke)));
        Dictionary<string, List<TtlvItem>> attrs = await AttributesV14Async(host, uid);
        Assert.Equal((uint)ObjectState.Deactivated, attrs["State"][0].EnumerationValue);
        Assert.True(attrs.ContainsKey("Deactivation Date"));
        Assert.Equal("rotated", attrs["Revocation Reason"][0].Find(KmipTag.RevocationMessage)!.TextValue);

        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Destroy, Uid(uid)))));
        attrs = await AttributesV14Async(host, uid);
        Assert.Equal((uint)ObjectState.Destroyed, attrs["State"][0].EnumerationValue);
        Assert.True(attrs.ContainsKey("Destroy Date"));
        Assert.True(attrs.ContainsKey(KmipAttributes.MaterialDeletionDateAttribute));
        Assert.Equal(KmipResultReason.IllegalOperation, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Get, Uid(uid)))));
        Assert.Equal(0, await LocateCountAsync(host, "life"));
    }

    [Fact]
    public async Task Kmip_20_maps_lifecycle_errors_to_20_reasons()
    {
        using KmipTestHost host = Host();
        string uid = await CreateAsync(host, null);
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.Destroy, Uid(uid)))));
        Assert.Equal(KmipResultReason.ObjectDestroyed, Reason(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.Get, Uid(uid)))));
        Assert.Equal(KmipResultReason.ObjectNotFound, Reason(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.Get, Uid(ObjectId.New().Value)))));

        string other = await CreateAsync(host, null);
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.Activate, Uid(other)))));
        Assert.Equal(KmipResultReason.WrongKeyLifecycleState, Reason(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.Activate, Uid(other)))));
    }

    [Fact]
    public async Task Create_and_activate_in_one_batch_use_the_id_placeholder()
    {
        using KmipTestHost host = Host();
        IReadOnlyList<TtlvItem> items = BatchItems(await host.SendAsync(Request(KmipVersion.V14, [CreateV14("ph"), Item(KmipOperation.Activate)])));
        Assert.All(items, i => Assert.Equal(KmipResultStatus.Success, Status(i)));
        Assert.Equal(UidOf(items[0]), UidOf(items[1]));
    }

    [Fact]
    public async Task Create_rejects_unsupported_requests_explicitly()
    {
        using KmipTestHost host = Host();
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, CreateV14(null, bits: 100))));
        TtlvItem secret = Item(KmipOperation.Create, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SecretData), TtlvItem.Structure(KmipTag.TemplateAttribute));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(await OneAsync(host, KmipVersion.V14, secret)));
        TtlvItem noAlgorithm = Item(KmipOperation.Create, TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey), TtlvItem.Structure(KmipTag.TemplateAttribute));
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, noAlgorithm)));
    }

    [Fact]
    public async Task Database_client_permissions_cannot_change_lifecycle_or_attributes()
    {
        using KmipTestHost host = new(GatewayPermissions.DatabaseClient, new NamespaceOptions { AllowDestroy = true });
        string uid = await CreateAsync(host, "p");
        foreach (TtlvItem item in (TtlvItem[])[Item(KmipOperation.Activate, Uid(uid)), Item(KmipOperation.Destroy, Uid(uid)), Item(KmipOperation.AddAttribute, Uid(uid), Attr1("Name", NameValue("q")))])
        {
            Assert.Equal(KmipResultReason.PermissionDenied, Reason(await OneAsync(host, KmipVersion.V14, item)));
        }
    }

    [Fact]
    public async Task Destroy_is_refused_when_the_namespace_does_not_allow_it()
    {
        using KmipTestHost host = new(All);
        string uid = await CreateAsync(host, null);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Destroy, Uid(uid)))));
    }

    [Fact]
    public async Task Attribute_operations_over_kmip_14()
    {
        using KmipTestHost host = Host();
        string uid = await CreateAsync(host, "n0");
        await CreateAsync(host, "taken");

        TtlvItem add = await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), Attr1("Name", NameValue("n1"))));
        Assert.Equal(KmipResultStatus.Success, Status(add));
        Assert.Equal(1, add.Find(KmipTag.ResponsePayload)!.Find(KmipTag.Attribute)!.Find(KmipTag.AttributeIndex)!.IntegerValue);
        Assert.Equal(1, await LocateCountAsync(host, "n1"));

        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), Attr1("Name", NameValue("taken"))))));

        TtlvItem contact = Attr1("Contact Information", TtlvItem.TextString(KmipTag.ContactInformation, "ops@example.invalid"));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), contact))));
        Assert.Equal(KmipResultReason.IllegalOperation, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), contact))));

        TtlvItem modify = TtlvItem.Structure(
            KmipTag.Attribute,
            TtlvItem.TextString(KmipTag.AttributeName, "Name"),
            TtlvItem.Integer(KmipTag.AttributeIndex, 1),
            NameValue("n2").WithTag(KmipTag.AttributeValue));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.ModifyAttribute, Uid(uid), modify))));
        Assert.Equal(0, await LocateCountAsync(host, "n1"));
        Assert.Equal(1, await LocateCountAsync(host, "n2"));

        TtlvItem delete = await OneAsync(host, KmipVersion.V14, Item(KmipOperation.DeleteAttribute, Uid(uid), TtlvItem.TextString(KmipTag.AttributeName, "Name")));
        Assert.Equal("n0", delete.Find(KmipTag.ResponsePayload)!.Find(KmipTag.Attribute)!.Find(KmipTag.AttributeValue)!.Find(KmipTag.NameValue)!.TextValue);
        Assert.Equal(0, await LocateCountAsync(host, "n0"));
        Dictionary<string, List<TtlvItem>> attrs = await AttributesV14Async(host, uid);
        Assert.Equal("n2", Assert.Single(attrs["Name"]).Find(KmipTag.NameValue)!.TextValue);
        Assert.Equal("ops@example.invalid", attrs["Contact Information"][0].TextValue);

        TtlvItem missing = Item(KmipOperation.DeleteAttribute, Uid(uid), TtlvItem.TextString(KmipTag.AttributeName, "Name"), TtlvItem.Integer(KmipTag.AttributeIndex, 5));
        Assert.Equal(KmipResultReason.IndexOutOfBounds, Reason(await OneAsync(host, KmipVersion.V14, missing)));
        Assert.Equal(KmipResultReason.ItemNotFound, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.DeleteAttribute, Uid(uid), TtlvItem.TextString(KmipTag.AttributeName, "Description")))));

        TtlvItem state = Attr1("State", TtlvItem.Enumeration(KmipTag.State, (uint)ObjectState.Active));
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.ModifyAttribute, Uid(uid), state))));
        TtlvItem mask = Attr1("Cryptographic Usage Mask", TtlvItem.Integer(KmipTag.CryptographicUsageMask, 4));
        Assert.Equal(KmipResultReason.FeatureNotSupported, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.ModifyAttribute, Uid(uid), mask))));
        TtlvItem indexed = TtlvItem.Structure(KmipTag.Attribute, TtlvItem.TextString(KmipTag.AttributeName, "Name"), TtlvItem.Integer(KmipTag.AttributeIndex, 1), NameValue("z").WithTag(KmipTag.AttributeValue));
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), indexed))));

        TtlvItem list = await OneAsync(host, KmipVersion.V14, Item(KmipOperation.GetAttributeList, Uid(uid)));
        string[] names = [.. list.Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.AttributeName).Select(n => n.TextValue)];
        Assert.Contains("Name", names);
        Assert.Contains("State", names);
        Assert.Contains("Contact Information", names);
        Assert.Equal(names.Length, names.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task Attribute_operations_over_kmip_20()
    {
        using KmipTestHost host = Host();
        string uid = await CreateAsync(host, "m0");

        TtlvItem Set(TtlvItem attr) => Item(KmipOperation.SetAttribute, Uid(uid), TtlvItem.Structure(KmipTag.NewAttribute, attr));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, Set(TtlvItem.TextString(KmipTag.Description, "first")))));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, Set(TtlvItem.TextString(KmipTag.Description, "second")))));
        Assert.Equal(KmipResultReason.MultiValuedAttribute, Reason(await OneAsync(host, KmipVersion.V20, Set(NameValue("x")))));
        Assert.Equal(KmipResultReason.AttributeReadOnly, Reason(await OneAsync(host, KmipVersion.V20, Set(TtlvItem.Enumeration(KmipTag.State, 2)))));
        // KMIP 2.x syntax (New Attribute) in a 1.4 request is refused, never ignored.
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, Set(TtlvItem.TextString(KmipTag.Description, "v1")))));
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V20, PgTdeLocate("m0"))));

        TtlvItem addDescription = Item(KmipOperation.AddAttribute, Uid(uid), TtlvItem.Structure(KmipTag.NewAttribute, TtlvItem.TextString(KmipTag.Description, "again")));
        Assert.Equal(KmipResultReason.AttributeSingleValued, Reason(await OneAsync(host, KmipVersion.V20, addDescription)));

        TtlvItem addName = Item(KmipOperation.AddAttribute, Uid(uid), TtlvItem.Structure(KmipTag.NewAttribute, NameValue("m1")));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, addName)));
        Assert.Equal(KmipResultReason.NonUniqueNameAttribute, Reason(await OneAsync(host, KmipVersion.V20, addName)));

        TtlvItem modifyNoCurrent = Item(KmipOperation.ModifyAttribute, Uid(uid), TtlvItem.Structure(KmipTag.NewAttribute, NameValue("m2")));
        Assert.Equal(KmipResultReason.MultiValuedAttribute, Reason(await OneAsync(host, KmipVersion.V20, modifyNoCurrent)));
        TtlvItem modify = Item(
            KmipOperation.ModifyAttribute,
            Uid(uid),
            TtlvItem.Structure(KmipTag.CurrentAttribute, NameValue("m1")),
            TtlvItem.Structure(KmipTag.NewAttribute, NameValue("m2")));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, modify)));
        Assert.Equal(KmipResultReason.AttributeInstanceNotFound, Reason(await OneAsync(host, KmipVersion.V20, modify)));
        Assert.Equal(1, await LocateCountAsync(host, "m2"));

        TtlvItem deleteByReference = Item(KmipOperation.DeleteAttribute, Uid(uid), TtlvItem.Enumeration(KmipTag.AttributeReference, (uint)KmipTag.Description));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, deleteByReference)));
        Assert.Equal(KmipResultReason.AttributeNotFound, Reason(await OneAsync(host, KmipVersion.V20, deleteByReference)));

        TtlvItem vendor = TtlvItem.Structure(
            KmipTag.Attribute,
            TtlvItem.TextString(KmipTag.VendorIdentification, "x"),
            TtlvItem.TextString(KmipTag.AttributeName, "owner"),
            TtlvItem.TextString(KmipTag.AttributeValue, "team-a"));
        Assert.Equal(KmipResultStatus.Success, Status(await OneAsync(host, KmipVersion.V20, Item(KmipOperation.AddAttribute, Uid(uid), TtlvItem.Structure(KmipTag.NewAttribute, vendor)))));

        TtlvItem list = (await OneAsync(host, KmipVersion.V20, Item(KmipOperation.GetAttributeList, Uid(uid)))).Find(KmipTag.ResponsePayload)!;
        List<TtlvItem> references = [.. list.FindAll(KmipTag.AttributeReference)];
        Assert.Contains(references, r => r.Type == TtlvType.Enumeration && r.EnumerationValue == (uint)KmipTag.State);
        Assert.Contains(references, r => r.Type == TtlvType.Structure && r.Find(KmipTag.AttributeName)!.TextValue == "owner");

        TtlvItem attrs = (await OneAsync(host, KmipVersion.V20, Item(KmipOperation.GetAttributes, Uid(uid)))).Find(KmipTag.ResponsePayload)!.Find(KmipTag.Attributes)!;
        Assert.Equal(["m0", "m2"], attrs.FindAll(KmipTag.Name).Select(n => n.Find(KmipTag.NameValue)!.TextValue));
        Assert.Null(attrs.Find(KmipTag.Description));
    }

    [Fact]
    public async Task Deactivation_date_in_the_past_deactivates_then_destroy_succeeds_like_secureblackbox_remove()
    {
        using KmipTestHost host = Host();
        string uid = await CreateAsync(host, "dd");
        AssertSuccess(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Activate, Uid(uid))));
        TtlvItem date = Attr1("Deactivation Date", TtlvItem.DateTime(KmipTag.DeactivationDate, DateTimeOffset.UtcNow.AddMinutes(-1)));
        AssertSuccess(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(uid), date)));
        Assert.Equal((uint)ObjectState.Deactivated, (await AttributesV14Async(host, uid))["State"][0].EnumerationValue);
        AssertSuccess(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.Destroy, Uid(uid))));

        // Once deactivated, the date is fixed.
        string other = await CreateAsync(host, null);
        TtlvItem activation = Attr1("Activation Date", TtlvItem.DateTime(KmipTag.ActivationDate, DateTimeOffset.UtcNow.AddMinutes(-1)));
        AssertSuccess(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.AddAttribute, Uid(other), activation)));
        Assert.Equal((uint)ObjectState.Active, (await AttributesV14Async(host, other))["State"][0].EnumerationValue);
        Assert.Equal(KmipResultReason.PermissionDenied, Reason(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.ModifyAttribute, Uid(other), activation))));
    }

    [Fact]
    public async Task Query_reports_operations_objects_and_vendor()
    {
        using KmipTestHost host = Host();
        TtlvItem query = Item(
            KmipOperation.Query,
            TtlvItem.Enumeration(KmipTag.QueryFunction, (uint)KmipQueryFunction.QueryOperations),
            TtlvItem.Enumeration(KmipTag.QueryFunction, (uint)KmipQueryFunction.QueryObjects),
            TtlvItem.Enumeration(KmipTag.QueryFunction, (uint)KmipQueryFunction.QueryServerInformation),
            TtlvItem.Enumeration(KmipTag.QueryFunction, (uint)KmipQueryFunction.QueryProfiles));
        TtlvItem payload = (await OneAsync(host, KmipVersion.V14, query)).Find(KmipTag.ResponsePayload)!;
        KmipOperation[] ops = [.. payload.FindAll(KmipTag.Operation).Select(o => (KmipOperation)o.EnumerationValue)];
        Assert.Contains(KmipOperation.Create, ops);
        Assert.Contains(KmipOperation.Destroy, ops);
        Assert.Contains(KmipOperation.DiscoverVersions, ops);
        Assert.DoesNotContain(KmipOperation.SetAttribute, ops);
        Assert.DoesNotContain(KmipOperation.Check, ops);
        Assert.Equal(3, payload.FindAll(KmipTag.ObjectType).Count());
        Assert.Equal(QueryHandler.VendorIdentification, payload.Find(KmipTag.VendorIdentification)!.TextValue);

        TtlvItem v2 = (await OneAsync(host, KmipVersion.V20, query)).Find(KmipTag.ResponsePayload)!;
        Assert.Contains(v2.FindAll(KmipTag.Operation), o => o.EnumerationValue == (uint)KmipOperation.SetAttribute);

        TtlvItem bad = Item(KmipOperation.Query, TtlvItem.Enumeration(KmipTag.QueryFunction, 0x7777));
        Assert.Equal(KmipResultReason.InvalidField, Reason(await OneAsync(host, KmipVersion.V14, bad)));
    }

    [Fact]
    public async Task Discover_versions_returns_all_or_the_common_versions_in_client_order()
    {
        using KmipTestHost host = Host();
        static TtlvItem Pv(int major, int minor) => TtlvItem.Structure(
            KmipTag.ProtocolVersion, TtlvItem.Integer(KmipTag.ProtocolVersionMajor, major), TtlvItem.Integer(KmipTag.ProtocolVersionMinor, minor));
        static string Format(TtlvItem p) => $"{p.Find(KmipTag.ProtocolVersionMajor)!.IntegerValue}.{p.Find(KmipTag.ProtocolVersionMinor)!.IntegerValue}";
        static string[] Versions(TtlvItem item) => [.. item.Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.ProtocolVersion).Select(Format)];

        Assert.Equal(["2.0", "1.4", "1.3", "1.2", "1.1", "1.0"], Versions(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.DiscoverVersions))));
        Assert.Equal(["1.2", "2.0"], Versions(await OneAsync(host, new KmipVersion(1, 2), Item(KmipOperation.DiscoverVersions, Pv(1, 2), Pv(3, 0), Pv(2, 0)))));
        Assert.Empty(Versions(await OneAsync(host, KmipVersion.V14, Item(KmipOperation.DiscoverVersions, Pv(3, 0)))));
    }

    [Fact]
    public async Task Unknown_client_still_gets_permission_denied_for_query_and_discover_versions()
    {
        using KmipTestHost host = Host();
        KmipConnectionContext anonymous = new(null, "127.0.0.1:2");
        IReadOnlyList<TtlvItem> items = BatchItems(await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.DiscoverVersions), Item(KmipOperation.Query)]), anonymous));
        Assert.All(items, i => Assert.Equal(KmipResultReason.PermissionDenied, Reason(i)));
    }
}
