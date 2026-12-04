using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>Hardening tests for the core: name ownership, index forgery, root key pinning and metadata rollback.</summary>
public sealed class CoreHardeningTests
{
    private const GatewayPermissions All = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.ModifyAttributes;
    private const GatewayPermissions AllWithDestroy = All | GatewayPermissions.Destroy;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_object_cannot_take_back_a_name_that_another_object_has_since_claimed()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        ManagedObject a = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x01), Ct);
        await f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = [] }, Ct); // A gives the name up
        ManagedObject b = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("shared", 0x02), Ct); // B claims it (generation 2)

        GatewayException taken = await Assert.ThrowsAsync<GatewayException>(() => f.Service.UpdateAttributesAsync(admin, a.Uid, o => o with { Names = ["shared"] }, Ct));
        Assert.Equal(GatewayError.DuplicateName, taken.Error);
        Assert.Equal(b.Uid, Assert.Single((await f.Service.LocateAsync(admin, new LocateQuery { Name = "shared" }, Ct)).Ids).Value);
    }

    [Fact]
    public async Task Locate_trusts_the_verified_document_not_the_index_fields()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        ManagedObject committed = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey(null, 0x10), Ct);

        // A correctly signed Provisional object whose (unauthenticated) index fields claim "Committed", as an attacker
        // with store-write rights could produce by editing the index of an interrupted registration.
        using Protection.NamespaceKeys keys = (await Protection.NamespaceKeyring.LoadExistingAsync(f.Registry.GetNamespace(f.Namespace), Ct))!;
        ManagedObject provisional = committed with { Uid = ObjectId.New().Value, Status = ObjectStatus.Provisional, Revision = 1 };
        MetaKey key = MetadataLayout.ObjectKey(f.Namespace, provisional.Uid);
        MetaDocument document = MetadataLayout.ObjectDocument(keys, key, provisional);
        Dictionary<string, string> forgedIndex = new(document.Index, StringComparer.Ordinal) { ["status"] = nameof(ObjectStatus.Committed) };
        await f.Metadata.TryInsertAsync(key, document with { Index = forgedIndex }, Ct);

        LocateResult located = await f.Service.LocateAsync(admin, new LocateQuery { Kind = ManagedObjectKind.SymmetricKey }, Ct);
        Assert.Equal(committed.Uid, Assert.Single(located.Ids).Value);
    }

    [Fact]
    public async Task A_replaced_root_key_document_is_refused_when_the_check_value_is_pinned()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("pinned", 0x21), Ct);
        string check;
        using (NamespaceKeys original = (await NamespaceKeyring.LoadExistingAsync(f.Registry.GetNamespace(f.Namespace), Ct))!)
        {
            check = original.CheckValue;
        }

        Assert.Equal(NamespaceKeys.CheckValueLength, check.Length);
        Assert.True(check.All(c => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c)));

        // With the right pin, everything works.
        using ManagedObjectService pinned = Service(f, check);
        using (ManagedObjectWithMaterial read = await pinned.GetAsync(admin, obj.Uid, Ct))
        {
            Assert.Equal(32, read.Material.Length);
        }

        // A store-write attacker wraps a root key of their choice (with an RSA KEK, the public key is enough) and
        // replaces the root key document; they could then re-sign every metadata document.
        using KeyMaterial chosen = KeyMaterial.Generate(32);
        WrappedKey wrapped = await f.Protector.WrapAsync(chosen.Memory, new ProtectionContext(f.Namespace, "ns-root"), Ct);
        byte[] forged = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            new RootKeyDocument(wrapped.ProviderName, wrapped.KeyId, wrapped.Algorithm, Convert.ToBase64String(wrapped.Ciphertext.Span), f.Clock.GetUtcNow()), CoreJson.Options);
        MetaKey rootKey = new(new MetaPartition(f.Namespace), MetadataLayout.RootKey);
        MetaEntry current = (await f.Metadata.GetAsync(rootKey, Ct))!;
        Assert.NotNull(await f.Metadata.TryReplaceAsync(rootKey, current.Document with { Body = forged }, current.ETag, Ct));

        using ManagedObjectService afterSubstitution = Service(f, check);
        GatewayException refused = await Assert.ThrowsAsync<GatewayException>(() => afterSubstitution.GetAsync(admin, obj.Uid, Ct));
        Assert.Equal(GatewayError.IntegrityFailure, refused.Error);
        Assert.Contains("RootKeyCheck", refused.Message, StringComparison.Ordinal);
        using KeysGateway.TestUtilities.CollectingLoggerFactory logs = new();
        (bool ready, _) = await NamespaceHealth.CheckAsync(Pinned(f, check), logs.CreateLogger("Health"), Ct);
        Assert.False(ready);
        Assert.Contains(logs.Entries, e => e.EventId == 1066); // the root key does not match the pin
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains(check, StringComparison.Ordinal));

        // Without a pin the substituted key would be accepted: that is the residual risk the pin closes.
        (bool unpinnedReady, _) = await NamespaceHealth.CheckAsync(f.Registry.GetNamespace(f.Namespace), Ct);
        Assert.True(unpinnedReady);
    }

    [Fact]
    public async Task A_pinned_namespace_does_not_create_a_root_key_when_the_document_is_missing()
    {
        using ServiceFixture f = new();
        GatewayPrincipal admin = new("admin", f.Namespace, All, "test");
        string pin = new('a', NamespaceKeys.CheckValueLength);

        using ManagedObjectService service = Service(f, pin);
        GatewayException refused = await Assert.ThrowsAsync<GatewayException>(() => service.RegisterAsync(admin, ServiceFixture.AesKey("new", 0x22), Ct));
        Assert.Equal(GatewayError.IntegrityFailure, refused.Error);
        Assert.Null(await f.Metadata.GetAsync(new MetaKey(new MetaPartition(f.Namespace), MetadataLayout.RootKey), Ct));
        (bool ready, _) = await NamespaceHealth.CheckAsync(Pinned(f, pin), Ct);
        Assert.False(ready);
    }

    [Fact]
    public async Task Metadata_rolled_back_to_before_a_destroy_cannot_reach_the_material()
    {
        using ServiceFixture f = new(new NamespaceOptions { AllowDestroy = true });
        GatewayPrincipal admin = new("admin", f.Namespace, AllWithDestroy, "test");
        ManagedObject obj = await f.Service.RegisterAsync(admin, ServiceFixture.AesKey("rollback", 0x23), Ct);
        MetaKey key = MetadataLayout.ObjectKey(f.Namespace, obj.Uid);
        MetaEntry before = (await f.Metadata.GetAsync(key, Ct))!; // a correctly signed, older document

        await f.Service.DestroyAsync(admin, obj.Uid, Ct); // Grace policy: the material is tagged, not yet deleted
        MetaEntry after = (await f.Metadata.GetAsync(key, Ct))!;
        Assert.NotNull(await f.Metadata.TryReplaceAsync(key, before.Document, after.ETag, Ct));

        Assert.Equal(ObjectState.PreActive, (await f.Service.GetMetadataAsync(admin, obj.Uid, Ct)).State); // the rollback took
        using ManagedObjectService other = f.NewService(); // no cached copy in another instance either
        GatewayException refused = await Assert.ThrowsAsync<GatewayException>(() => other.GetAsync(admin, obj.Uid, Ct));
        Assert.Equal(GatewayError.IntegrityFailure, refused.Error);
    }

    private static GatewayNamespace Pinned(ServiceFixture f, string check)
        => new(f.Namespace, f.Metadata, f.Material, f.Protector, f.Options with { RootKeyCheck = check });

    private static ManagedObjectService Service(ServiceFixture f, string check)
        => new(new NamespaceRegistry([Pinned(f, check)]), f.Clock, NullLogger<ManagedObjectService>.Instance);
}
