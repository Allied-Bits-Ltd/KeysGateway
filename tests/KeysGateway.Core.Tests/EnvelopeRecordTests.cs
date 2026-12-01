using KeysGateway.Core.Protection;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

public sealed class EnvelopeRecordTests
{
    private static readonly EnvelopeHeader Header = new("pg-a", ObjectId.New().Value, MaterialRecordId.New().Value, ManagedObjectKind.SymmetricKey, "AES", 32);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Round_trip_returns_material_and_descriptor()
    {
        using DevelopmentKeyProtector protector = new();
        byte[] material = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        SealedDescriptor descriptor = new() { Names = ["n"], InitialState = ObjectState.PreActive, LengthBits = 256 };
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(Header, descriptor, material, protector, Ct);

        Assert.Equal(Header, EnvelopeRecord.ReadHeader(record));
        (SealedDescriptor d, KeyMaterial m) = await EnvelopeRecord.UnprotectAsync(record, Header, protector, Ct);
        using (m)
        {
            Assert.True(m.FixedTimeEquals(material));
            Assert.Equal(["n"], d.Names);
            Assert.Equal(256, d.LengthBits);
        }
    }

    [Fact]
    public async Task Every_flipped_byte_is_detected()
    {
        using DevelopmentKeyProtector protector = new();
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(Header, new SealedDescriptor(), new byte[32], protector, Ct);
        byte[] payload = record.Payload.ToArray();
        for (int i = 0; i < payload.Length; i++)
        {
            byte[] tampered = (byte[])payload.Clone();
            tampered[i] ^= 0x01;
            await Assert.ThrowsAsync<GatewayException>(() => EnvelopeRecord.UnprotectAsync(new ProtectedRecord(1, tampered), null, protector, Ct));
        }
    }

    [Fact]
    public async Task Header_mismatch_is_refused()
    {
        using DevelopmentKeyProtector protector = new();
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(Header, new SealedDescriptor(), new byte[32], protector, Ct);
        GatewayException ex = await Assert.ThrowsAsync<GatewayException>(
            () => EnvelopeRecord.UnprotectAsync(record, Header with { ObjectId = ObjectId.New().Value }, protector, Ct));
        Assert.Equal(GatewayError.IntegrityFailure, ex.Error);
    }

    [Fact]
    public async Task Different_protector_cannot_unwrap()
    {
        using DevelopmentKeyProtector protector = new();
        using DevelopmentKeyProtector other = new();
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(Header, new SealedDescriptor(), new byte[32], protector, Ct);
        await Assert.ThrowsAsync<GatewayException>(() => EnvelopeRecord.UnprotectAsync(record, Header, other, Ct));
    }

    [Fact]
    public async Task Development_protector_binds_context()
    {
        using DevelopmentKeyProtector protector = new();
        ProtectionContext context = new(NamespaceId.Parse("a"), "obj:x");
        WrappedKey wrapped = await protector.WrapAsync(new byte[32], context, Ct);
        using KeyMaterial ok = await protector.UnwrapAsync(wrapped, context, Ct);
        await Assert.ThrowsAnyAsync<System.Security.Cryptography.CryptographicException>(
            () => protector.UnwrapAsync(wrapped, new ProtectionContext(NamespaceId.Parse("b"), "obj:x"), Ct));
        await Assert.ThrowsAnyAsync<System.Security.Cryptography.CryptographicException>(
            () => protector.UnwrapAsync(wrapped, context with { Purpose = "obj:y" }, Ct));
        Assert.False(protector.Capabilities.IsProductionGrade);
    }

    [Fact]
    public void Namespace_keys_are_namespace_bound_and_hashes_are_keyed()
    {
        byte[] root = new byte[32];
        using NamespaceKeys a = new(NamespaceId.Parse("a"), root);
        using NamespaceKeys b = new(NamespaceId.Parse("b"), root);
        using NamespaceKeys a2 = new(NamespaceId.Parse("a"), root);
        Assert.Equal(a.NameHash("name", "x"), a2.NameHash("name", "x"));
        Assert.NotEqual(a.NameHash("name", "x"), b.NameHash("name", "x"));
        Assert.NotEqual(a.NameHash("name", "x"), a.NameHash("group", "x"));
        Assert.Matches("^[0-9a-f]{64}$", a.NameHash("name", "x"));
        byte[] mac = a.Mac("doc", [1, 2, 3]);
        Assert.True(a.VerifyMac("doc", [1, 2, 3], mac));
        Assert.False(a.VerifyMac("mat", [1, 2, 3], mac));
        Assert.False(b.VerifyMac("doc", [1, 2, 3], mac));
    }
}
