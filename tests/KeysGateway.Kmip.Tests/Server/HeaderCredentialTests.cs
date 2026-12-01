using System.Security.Cryptography;

using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>Header credentials as a second factor on top of the client certificate.</summary>
public sealed class HeaderCredentialTests
{
    private static readonly byte[] Pepper = RandomNumberGenerator.GetBytes(32);

    private static TtlvItem Auth(string user, string password, KmipCredentialType type = KmipCredentialType.UsernameAndPassword) => TtlvItem.Structure(
        KmipTag.Authentication,
        TtlvItem.Structure(
            KmipTag.Credential,
            TtlvItem.Enumeration(KmipTag.CredentialType, (uint)type),
            TtlvItem.Structure(KmipTag.CredentialValue, TtlvItem.TextString(KmipTag.Username, user), TtlvItem.TextString(KmipTag.Password, password))));

    private static KmipConnectionContext WithCredential(KmipTestHost host) => new(host.Connection.Principal, "127.0.0.1:3")
    {
        Credential = new KmipCredentialRequirement("sbb", KmipCredentialRequirement.Hash(Pepper, "sbb", "right-password"), Pepper),
    };

    private static async Task<KmipResultReason?> ReasonAsync(KmipTestHost host, KmipConnectionContext connection, TtlvItem? auth)
    {
        TtlvItem request = Request(KmipVersion.V14, [PgTdeLocate("x"), PgTdeLocate("y")], auth is null ? null : [auth]);
        IReadOnlyList<TtlvItem> items = BatchItems(await host.SendAsync(request, connection));
        Assert.Equal(items.Count == 1 ? 1 : 2, items.Count);
        return items.Select(Reason).Distinct().Single();
    }

    [Fact]
    public async Task Rule_with_a_credential_requires_the_matching_username_and_password()
    {
        using KmipTestHost host = new(GatewayPermissions.DatabaseClient);
        KmipConnectionContext connection = WithCredential(host);
        Assert.Null(await ReasonAsync(host, connection, Auth("sbb", "right-password")));
        Assert.Equal(KmipResultReason.AuthenticationNotSuccessful, await ReasonAsync(host, connection, null));
        Assert.Equal(KmipResultReason.AuthenticationNotSuccessful, await ReasonAsync(host, connection, Auth("sbb", "wrong-password")));
        Assert.Equal(KmipResultReason.AuthenticationNotSuccessful, await ReasonAsync(host, connection, Auth("other", "right-password")));
        Assert.Equal(KmipResultReason.FeatureNotSupported, await ReasonAsync(host, connection, Auth("sbb", "right-password", KmipCredentialType.Device)));
    }

    [Fact]
    public async Task Rule_without_a_credential_still_refuses_header_credentials()
    {
        using KmipTestHost host = new(GatewayPermissions.DatabaseClient);
        Assert.Equal(KmipResultReason.FeatureNotSupported, await ReasonAsync(host, host.Connection, Auth("sbb", "right-password")));
        Assert.Null(await ReasonAsync(host, host.Connection, null));
    }

    [Fact]
    public void Requirement_validates_its_configuration()
    {
        Assert.Throws<ArgumentException>(() => new KmipCredentialRequirement("u", "not-hex", Pepper));
        Assert.Throws<ArgumentException>(() => new KmipCredentialRequirement("u", new string('a', 64), new byte[16]));
        Assert.NotEqual(KmipCredentialRequirement.Hash(Pepper, "a", "b\nc"), KmipCredentialRequirement.Hash(Pepper, "a\nb", "c"));
    }
}
