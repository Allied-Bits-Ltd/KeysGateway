using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>
/// Objects stored before reserved attribute names were refused from clients may hold
/// "y-" attributes or the gateway's prefix in another case. They still load and can be read and deleted, but not
/// added or changed.
/// </summary>
public sealed class LegacyAttributeTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 3))];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("y-legacy")]
    [InlineData("x-KG-legacy")]
    public async Task A_stored_reserved_attribute_can_be_read_and_deleted_but_not_added(string name)
    {
        using KmipTestHost host = new(All);
        string uid = Uid(await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("legacy-" + name, Key)])));
        await SeedAsync(host, uid, name);

        Assert.Equal(["old"], await ValuesAsync(host, uid, name));

        // Other attribute changes keep it.
        TtlvItem custom = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1("x-mine", TtlvItem.TextString(KmipTag.AttributeValue, "v")));
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [custom])))[0]));
        Assert.Equal(["old"], await ValuesAsync(host, uid, name));

        TtlvItem add = Item(KmipOperation.AddAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), Attr1(name, TtlvItem.TextString(KmipTag.AttributeValue, "new")));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [add])))[0]));
        TtlvItem modify = Item(
            KmipOperation.ModifyAttribute,
            TtlvItem.TextString(KmipTag.UniqueIdentifier, uid),
            TtlvItem.Structure(KmipTag.Attribute, TtlvItem.TextString(KmipTag.AttributeName, name), TtlvItem.Integer(KmipTag.AttributeIndex, 0), TtlvItem.TextString(KmipTag.AttributeValue, "new")));
        Assert.NotEqual(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [modify])))[0]));
        Assert.Equal(["old"], await ValuesAsync(host, uid, name));

        TtlvItem delete = Item(KmipOperation.DeleteAttribute, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), TtlvItem.TextString(KmipTag.AttributeName, name), TtlvItem.Integer(KmipTag.AttributeIndex, 0));
        Assert.Equal(KmipResultStatus.Success, Status(BatchItems(await host.SendAsync(Request(KmipVersion.V14, [delete])))[0]));
        Assert.Empty(await ValuesAsync(host, uid, name));
        Assert.DoesNotContain((await host.Service.GetMetadataAsync(Principal(host), uid, Ct)).ProtocolAttributes.Keys, k => k.Contains(name, StringComparison.Ordinal));
    }

    private static GatewayPrincipal Principal(KmipTestHost host) => new("seed", host.NamespaceId, All, "test");

    // Writes the attribute as an older release stored it, below the KMIP layer that now refuses the name.
    private static async Task SeedAsync(KmipTestHost host, string uid, string name)
        => await host.Service.UpdateAttributesAsync(
            Principal(host),
            uid,
            o => o with
            {
                ProtocolAttributes = new Dictionary<string, string>(o.ProtocolAttributes, StringComparer.Ordinal)
                {
                    [KmipAttributes.AttrPrefix + name + "#0"] = Convert.ToBase64String(TtlvWriter.Encode(TtlvItem.TextString(KmipTag.AttributeValue, "old"))),
                },
            },
            Ct);

    private static async Task<List<string>> ValuesAsync(KmipTestHost host, string uid, string name)
    {
        TtlvItem response = await host.SendAsync(Request(KmipVersion.V14, [Item(KmipOperation.GetAttributes, TtlvItem.TextString(KmipTag.UniqueIdentifier, uid), TtlvItem.TextString(KmipTag.AttributeName, name))]));
        TtlvItem item = BatchItems(response)[0];
        Assert.Equal(KmipResultStatus.Success, Status(item));
        IEnumerable<TtlvItem> matching = item.Find(KmipTag.ResponsePayload)!.FindAll(KmipTag.Attribute).Where(a => a.Find(KmipTag.AttributeName)?.TextValue == name);
        return [.. matching.Select(a => a.Find(KmipTag.AttributeValue)!.TextValue)];
    }

    private static string Uid(TtlvItem response) => BatchItems(response)[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;
}
