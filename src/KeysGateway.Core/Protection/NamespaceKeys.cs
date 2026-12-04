using System.Security.Cryptography;
using System.Text;
using KeysGateway.Core.Translations;

namespace KeysGateway.Core.Protection;

/// <summary>
/// Keys derived from a namespace root key: <c>K_meta</c> for MACs over metadata documents, index
/// entries and material, and <c>K_name</c> for keyed name hashes.
/// </summary>
public sealed class NamespaceKeys : IDisposable
{
    private const int MacLength = 32;
    private const int CheckValueBytes = 16;
    private readonly KeyMaterial meta;
    private readonly KeyMaterial name;

    /// <summary>Initializes a new instance of the <see cref="NamespaceKeys"/> class.</summary>
    /// <param name="namespaceId">The namespace, bound into the derivation.</param>
    /// <param name="rootKey">The 256-bit namespace root key. It is not retained.</param>
    public NamespaceKeys(NamespaceId namespaceId, ReadOnlySpan<byte> rootKey)
    {
        if (rootKey.Length != 32)
        {
            throw new ArgumentException(CoreMessages.RootKeyLengthInvalid.CurrentValue, nameof(rootKey));
        }

        byte[] salt = Encoding.UTF8.GetBytes("kg/1/ns:" + namespaceId.Value);
        meta = Derive(rootKey, salt, "kg/1/meta");
        name = Derive(rootKey, salt, "kg/1/name");
        Span<byte> check = stackalloc byte[CheckValueBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, rootKey, check, salt, Encoding.ASCII.GetBytes("kg/1/check"));
        CheckValue = Convert.ToHexStringLower(check);
    }

    /// <summary>Gets the length of <see cref="CheckValue"/> in hexadecimal characters.</summary>
    public static int CheckValueLength => CheckValueBytes * 2;

    /// <summary>
    /// Gets the root-key check value: 128 bits derived from the root key with its own label, as lowercase hexadecimal.
    /// It identifies the root key without revealing it or any derived key, so it can be kept in the configuration and
    /// compared at start-up to detect a substituted root key document.
    /// </summary>
    public string CheckValue { get; }

    /// <summary>Computes a MAC over a labelled message: HMAC-SHA-256(K_meta, label || 0x00 || data).</summary>
    /// <param name="label">A domain-separation label, for example "doc" or "mat".</param>
    /// <param name="data">The data.</param>
    /// <returns>The 32-byte MAC.</returns>
    public byte[] Mac(string label, ReadOnlySpan<byte> data) => Mac(label, data, []);

    /// <summary>
    /// The MAC of <c>label || 0x00 || first || second</c>, computed incrementally so that callers need not copy secret
    /// data into a temporary array (the result equals <see cref="Mac(string, ReadOnlySpan{byte})"/> over the
    /// concatenation of <paramref name="first"/> and <paramref name="second"/>).
    /// </summary>
    /// <param name="label">The domain label.</param>
    /// <param name="first">The first part of the data.</param>
    /// <param name="second">The second part of the data.</param>
    /// <returns>The 32-byte MAC.</returns>
    public byte[] Mac(string label, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, meta.Span);
        hmac.AppendData(Encoding.ASCII.GetBytes(label));
        hmac.AppendData([0]);
        hmac.AppendData(first);
        hmac.AppendData(second);
        return hmac.GetHashAndReset();
    }

    /// <summary>Verifies a MAC in constant time.</summary>
    /// <param name="label">The label used when computing it.</param>
    /// <param name="data">The data.</param>
    /// <param name="mac">The MAC to verify.</param>
    /// <returns><see langword="true"/> if the MAC is valid.</returns>
    public bool VerifyMac(string label, ReadOnlySpan<byte> data, ReadOnlySpan<byte> mac)
        => mac.Length == MacLength && CryptographicOperations.FixedTimeEquals(Mac(label, data), mac);

    /// <summary>
    /// Returns the keyed hash of a name as 64 lowercase hexadecimal characters, so storage keys and listings never
    /// reveal names and guessed names cannot be confirmed without the key.
    /// </summary>
    /// <param name="kind">The kind of name (for example "name" or "group"), for domain separation.</param>
    /// <param name="value">The name.</param>
    /// <returns>The hash.</returns>
    public string NameHash(string kind, string value)
    {
        byte[] input = Encoding.UTF8.GetBytes(kind + "\0" + value);
        return Convert.ToHexStringLower(HMACSHA256.HashData(name.Span, input));
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        meta.Dispose();
        name.Dispose();
    }

    private static KeyMaterial Derive(ReadOnlySpan<byte> rootKey, byte[] salt, string info)
    {
        byte[] infoBytes = Encoding.ASCII.GetBytes(info);
        byte[] root = rootKey.ToArray();
        try
        {
            return KeyMaterial.Create(32, destination => HKDF.DeriveKey(HashAlgorithmName.SHA256, root, destination, salt, infoBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(root);
        }
    }
}
