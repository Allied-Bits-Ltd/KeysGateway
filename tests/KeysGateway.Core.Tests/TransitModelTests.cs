using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

public sealed class TransitModelTests
{
    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Records_ToString_ShowsLengthsAndNeverSecrets()
    {
        const string Ciphertext = "vault:v1:c2VjcmV0LWNpcGhlcnRleHQ=";
        using KeyMaterial plaintext = KeyMaterial.CopyFrom("top-secret-plaintext"u8);

        string item = new TransitItem { Plaintext = plaintext, Ciphertext = Ciphertext, ContextLength = 3, Reference = "ref-1" }.ToString();
        string result = new TransitItemResult(Ciphertext, plaintext, 2, "ref-1", TransitItemError.None).ToString();
        string dataKey = new TransitDataKey(Ciphertext, plaintext, 2).ToString();

        foreach (string text in new[] { item, result, dataKey })
        {
            Assert.DoesNotContain("c2VjcmV0", text, StringComparison.Ordinal);
            Assert.DoesNotContain("vault:v1:", text, StringComparison.Ordinal);
            Assert.DoesNotContain("top-secret", text, StringComparison.Ordinal);
            Assert.Contains($"CiphertextLength = {Ciphertext.Length}", text, StringComparison.Ordinal);
        }

        Assert.Contains("PlaintextLength = 20", item, StringComparison.Ordinal);
        Assert.Contains("Reference = ref-1", result, StringComparison.Ordinal);
        Assert.Contains("KeyVersion = 2", dataKey, StringComparison.Ordinal);
    }

    [Fact]
    public void Permissions_ParseNewNames()
    {
        Assert.True(Enum.TryParse("Encrypt", out GatewayPermissions encrypt));
        Assert.Equal(GatewayPermissions.Encrypt, encrypt);
        Assert.True(Enum.TryParse("Decrypt", out GatewayPermissions decrypt));
        Assert.Equal(GatewayPermissions.Decrypt, decrypt);
        Assert.True(Enum.TryParse("TransitClient", out GatewayPermissions client));
        Assert.Equal(GatewayPermissions.Encrypt | GatewayPermissions.Decrypt | GatewayPermissions.ReadMetadata, client);
        Assert.Equal(1 << 8, (int)GatewayPermissions.Encrypt);
        Assert.Equal(1 << 9, (int)GatewayPermissions.Decrypt);

        Assert.False(GatewayPermissions.DatabaseClient.HasFlag(GatewayPermissions.Encrypt));
        Assert.False(GatewayPermissions.DatabaseClient.HasFlag(GatewayPermissions.Decrypt));
        Assert.Equal(5, (int)ManagedObjectKind.TransitKeyVersion);
    }

    [Theory]
    [InlineData(null, TransitKeyTypeLookup.Supported)]
    [InlineData("", TransitKeyTypeLookup.Supported)]
    [InlineData("aes256-gcm96", TransitKeyTypeLookup.Supported)]
    [InlineData("aes128-gcm96", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("chacha20-poly1305", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("ed25519", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("ecdsa-p256", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("ecdsa-p384", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("ecdsa-p521", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("rsa-2048", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("rsa-3072", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("rsa-4096", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("hmac", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("managed_key", TransitKeyTypeLookup.KnownUnsupported)]
    [InlineData("AES256-GCM96", TransitKeyTypeLookup.Unknown)]
    [InlineData("foo", TransitKeyTypeLookup.Unknown)]
    public void KeyTypes_Lookup(string? name, TransitKeyTypeLookup expected)
    {
        Assert.Equal(expected, TransitKeyTypes.Lookup(name, out TransitKeyType type));
        Assert.Equal(expected == TransitKeyTypeLookup.Supported ? TransitKeyType.Aes256Gcm96 : default, type);
        Assert.Equal(expected, TransitKeyTypes.Lookup(name));
        Assert.Equal("aes256-gcm96", TransitKeyTypes.Name(TransitKeyType.Aes256Gcm96));
    }

    [Fact]
    public async Task TransitDocument_SignsAndVerifies()
    {
        using NamespaceKeys keys = new(Ns, new byte[32]);
        TransitKeyDocument document = Document();
        MetaKey key = MetadataLayout.TransitKeyKey(Ns, MetadataLayout.TransitNameHash(keys, "transit", "orders"), 1);
        MetaDocument signed = MetadataLayout.TransitDocument(keys, key, document);

        TransitKeyDocument read = SignedDocuments.Verify<TransitKeyDocument>(keys, key, signed.Body);

        Assert.Equal(document.Name, read.Name);
        Assert.Equal(document.Mount, read.Mount);
        Assert.Equal(1, read.Format);
        Assert.Equal(1, read.MinDecryptionVersion);
        Assert.Equal(2, read.LatestVersion);
        Assert.Equal(2, read.Versions.Count);
        Assert.Equal(document.Versions[1].MaterialMac, read.Versions[1].MaterialMac);
        Assert.True(read.Versions[1].Destroyed);
        await Task.CompletedTask;
    }

    [Fact]
    public void TransitDocument_TamperFails()
    {
        using NamespaceKeys keys = new(Ns, new byte[32]);
        MetaKey key = MetadataLayout.TransitKeyKey(Ns, MetadataLayout.TransitNameHash(keys, "transit", "orders"), 1);
        byte[] body = MetadataLayout.TransitDocument(keys, key, Document()).Body.ToArray();

        byte[] flipped = (byte[])body.Clone();
        flipped[10] ^= 0x01;
        Assert.Equal(GatewayError.IntegrityFailure, Assert.Throws<GatewayException>(() => SignedDocuments.Verify<TransitKeyDocument>(keys, key, flipped)).Error);

        // Bound to its key: the same body under another generation's key does not verify.
        MetaKey other = MetadataLayout.TransitKeyKey(Ns, MetadataLayout.TransitNameHash(keys, "transit", "orders"), 2);
        Assert.Equal(GatewayError.IntegrityFailure, Assert.Throws<GatewayException>(() => SignedDocuments.Verify<TransitKeyDocument>(keys, other, body)).Error);
    }

    [Fact]
    public void TransitKeyKey_And_Hashes_Layout()
    {
        using NamespaceKeys keys = new(Ns, new byte[32]);
        string hash = MetadataLayout.TransitNameHash(keys, "transit", "orders");
        Assert.Equal($"tk:{hash}:g3", MetadataLayout.TransitKeyKey(Ns, hash, 3).Key);
        Assert.Equal(keys.NameHash("tkname", "transit\norders"), hash);
        Assert.Equal(keys.NameHash("tkmount", "transit"), MetadataLayout.TransitMountHash(keys, "transit"));
        Assert.NotEqual(hash, MetadataLayout.TransitNameHash(keys, "transit2", "orders"));
        Assert.NotEqual(hash, MetadataLayout.KvPathHash(keys, "transit", "orders"));
    }

    [Fact]
    public void TransitIndex_RetireAndMountFields()
    {
        using NamespaceKeys keys = new(Ns, new byte[32]);
        string mountField = "tkmount." + MetadataLayout.TransitMountHash(keys, "transit");

        Dictionary<string, string> live = MetadataLayout.TransitIndex(keys, Document());
        Assert.Equal("1", live["tkretire"]); // version 2 is destroyed and not yet deleted
        Assert.Equal("1", live[mountField]);

        TransitKeyDocument settled = Document() with { Versions = [Version(1), Version(2) with { Destroyed = true, MaterialDeletionRequested = true }] };
        Assert.Equal("0", MetadataLayout.TransitIndex(keys, settled)["tkretire"]);

        TransitKeyDocument deleted = settled with { Deleted = true };
        Dictionary<string, string> ended = MetadataLayout.TransitIndex(keys, deleted);
        Assert.Equal("0", ended["tkretire"]);
        Assert.False(ended.ContainsKey(mountField));
    }

    [Fact]
    public async Task SealedDescriptor_RoundTripsTransitFields()
    {
        using DevelopmentKeyProtector protector = new();
        EnvelopeHeader header = new("pg-a", ObjectId.New().Value, MaterialRecordId.New().Value, ManagedObjectKind.TransitKeyVersion, "AES", 64);
        SealedDescriptor descriptor = new()
        {
            TransitMount = "transit",
            TransitKey = "orders",
            TransitVersion = 3,
            TransitGeneration = 2,
            TransitKeyType = TransitKeyTypes.Aes256Gcm96,
        };
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(header, descriptor, new byte[64], protector, Ct);

        (SealedDescriptor read, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, header, protector, Ct);
        using (material)
        {
            Assert.Equal(64, material.Length);
        }

        Assert.Equal("transit", read.TransitMount);
        Assert.Equal("orders", read.TransitKey);
        Assert.Equal(3, read.TransitVersion);
        Assert.Equal(2, read.TransitGeneration);
        Assert.Equal("aes256-gcm96", read.TransitKeyType);
        Assert.Null(read.KvMount);
    }

    [Fact]
    public void SealedDescriptor_OmitsTransitFieldsWhenUnset()
    {
        string json = System.Text.Json.JsonSerializer.Serialize(new SealedDescriptor(), CoreJson.Options);
        Assert.DoesNotContain("transit", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SealedDescriptor_WithoutTransitGeneration_StillParses()
    {
        const string json = "{\"format\":1,\"transitMount\":\"transit\",\"transitKey\":\"orders\",\"transitVersion\":3,\"transitKeyType\":\"aes256-gcm96\"}";
        SealedDescriptor read = System.Text.Json.JsonSerializer.Deserialize<SealedDescriptor>(json, CoreJson.Options)!;
        Assert.Equal(("transit", "orders", 3), (read.TransitMount, read.TransitKey, read.TransitVersion));
        Assert.Null(read.TransitGeneration);
    }

    [Fact]
    public void TransitMount_HasEmptyDescriptionByDefault()
    {
        TransitMount mount = new("transit", Ns);
        Assert.Equal(string.Empty, mount.Description);
        Assert.Equal("transit", mount.Path);
        Assert.Equal(Ns, mount.Namespace);
    }

    private static TransitStoredVersion Version(int n) => new()
    {
        Version = n,
        Uid = ObjectId.New().Value,
        RecordId = MaterialRecordId.New().Value,
        MaterialMac = "ab" + n,
        Length = 64,
        Created = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero),
    };

    private static TransitKeyDocument Document() => new()
    {
        Mount = "transit",
        Name = "orders",
        Generation = 1,
        Type = TransitKeyTypes.Aes256Gcm96,
        LatestVersion = 2,
        Created = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero),
        Updated = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero),
        Versions = [Version(1), Version(2) with { Destroyed = true }],
    };
}
