using System.Security.Cryptography;

using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>
/// A cryptography client over <see cref="FakeKeyVault"/>: wrap behaves like the SDK's local RSA wrap (current
/// version for a versionless id, versioned kid in the result); unwrap requires a versioned id, as recorded in wrapped keys.
/// </summary>
internal sealed class FakeCryptographyClient(FakeKeyVault vault, Uri keyId) : CryptographyClient
{
    public override async Task<WrapResult> WrapKeyAsync(KeyWrapAlgorithm algorithm, byte[] key, CancellationToken cancellationToken = default)
    {
        await vault.Faults.GateAsync(cancellationToken);
        if (algorithm != KeyWrapAlgorithm.RsaOaep256)
        {
            throw new RequestFailedException(400, "Unsupported algorithm.", "BadParameter", null);
        }

        string version = vault.Resolve(keyId);
        byte[] encrypted = vault.Rsa(version).Encrypt(key, RSAEncryptionPadding.OaepSHA256);
        return CryptographyModelFactory.WrapResult(FakeKeyVault.VersionedKeyId(version).AbsoluteUri, encrypted, algorithm);
    }

    public override async Task<UnwrapResult> UnwrapKeyAsync(KeyWrapAlgorithm algorithm, byte[] encryptedKey, CancellationToken cancellationToken = default)
    {
        vault.RecordUnwrap(keyId);
        await vault.Faults.GateAsync(cancellationToken);
        if (!vault.Enabled)
        {
            throw new RequestFailedException(403, "Operation unwrapKey is not allowed on a disabled key.", "Forbidden", null);
        }

        string version = vault.Resolve(keyId);
        try
        {
            byte[] plaintext = vault.Rsa(version).Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
            return CryptographyModelFactory.UnwrapResult(FakeKeyVault.VersionedKeyId(version).AbsoluteUri, plaintext, algorithm);
        }
        catch (CryptographicException)
        {
            throw new RequestFailedException(400, "The parameter is incorrect.", "BadParameter", null);
        }
    }
}
