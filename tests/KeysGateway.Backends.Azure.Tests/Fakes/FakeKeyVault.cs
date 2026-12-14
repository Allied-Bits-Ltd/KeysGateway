using System.Security.Cryptography;

using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>
/// An in-memory Key Vault key with RSA-2048 versions (System.Security.Cryptography.RSA) and the properties the
/// protector's health check inspects.
/// </summary>
internal sealed class FakeKeyVault : IDisposable
{
    public const string KeyName = "kek";

    public static readonly Uri VaultUri = new("https://fake-kek.vault.azure.net/");

    private readonly Dictionary<string, RSA> versions = new(StringComparer.Ordinal);
    private readonly List<Uri> unwrapCalls = new();

    public FakeKeyVault() => CurrentVersion = Rotate();

    public static Uri VersionlessKeyId => new(VaultUri, "keys/" + KeyName);

    public string CurrentVersion { get; private set; }

    public FakeFaults Faults { get; } = new();

    public bool Enabled { get; set; } = true;

    public DateTimeOffset? ExpiresOn { get; set; }

    public DateTimeOffset? NotBefore { get; set; }

    public string? RecoveryLevel { get; set; } = "Recoverable";

    public IReadOnlyList<KeyOperation> KeyOperations { get; set; } = [KeyOperation.WrapKey, KeyOperation.UnwrapKey, KeyOperation.Encrypt, KeyOperation.Decrypt];

    public IReadOnlyList<Uri> UnwrapCalls
    {
        get
        {
            lock (unwrapCalls)
            {
                return unwrapCalls.ToList();
            }
        }
    }

    public static Uri VersionedKeyId(string version) => new(VaultUri, $"keys/{KeyName}/{version}");

    public string Rotate() => Import(Guid.NewGuid().ToString("N"));

    /// <summary>Adds a version and makes it current, as a create, import or rotation does.</summary>
    public string Import(string version)
    {
        versions[version] = RSA.Create(2048);
        CurrentVersion = version;
        return version;
    }

    public RSA Rsa(string version) => versions[version];

    public bool HasVersion(string version) => versions.ContainsKey(version);

    /// <summary>Decrypts RSA-OAEP-256 ciphertext directly (test inspection of the wrapped plaintext layout).</summary>
    public byte[] DecryptDirect(string version, byte[] ciphertext) => versions[version].Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256);

    public CryptographyClient Client(Uri keyId) => new FakeCryptographyClient(this, keyId);

    public KeyVaultKey Key(string? version = null)
    {
        version = string.IsNullOrEmpty(version) ? CurrentVersion : version;
        KeyProperties properties = KeyModelFactory.KeyProperties(
            VersionedKeyId(version), VaultUri, KeyName, version, managed: false, createdOn: DateTimeOffset.UtcNow.AddDays(-1), updatedOn: null, recoveryLevel: RecoveryLevel);
        properties.Enabled = Enabled;
        properties.ExpiresOn = ExpiresOn;
        properties.NotBefore = NotBefore;
        JsonWebKey jwk = new(versions[version], includePrivateParameters: false, KeyOperations);
        return KeyModelFactory.KeyVaultKey(properties, jwk);
    }

    public void RecordUnwrap(Uri keyId)
    {
        lock (unwrapCalls)
        {
            unwrapCalls.Add(keyId);
        }
    }

    /// <summary>Resolves the version a key identifier names; versionless identifiers resolve to the current version.</summary>
    public string Resolve(Uri keyId)
    {
        string[] segments = keyId.AbsolutePath.Trim('/').Split('/');
        return segments.Length >= 3 ? segments[2] : CurrentVersion;
    }

    public void Dispose()
    {
        foreach (RSA rsa in versions.Values)
        {
            rsa.Dispose();
        }
    }
}
