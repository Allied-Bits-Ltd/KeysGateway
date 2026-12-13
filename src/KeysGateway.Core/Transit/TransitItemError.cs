namespace KeysGateway.Core.Transit;

/// <summary>Why one item of a Transit request failed.</summary>
public enum TransitItemError
{
    /// <summary>No error.</summary>
    None,

    /// <summary>The ciphertext does not start with <c>vault:v</c>.</summary>
    BadCiphertextPrefix,

    /// <summary>The ciphertext's version is not a plain positive decimal number.</summary>
    BadCiphertextVersion,

    /// <summary>The ciphertext's payload is not standard padded Base64.</summary>
    BadCiphertextBase64,

    /// <summary>The ciphertext's payload is shorter than a nonce plus an authentication tag.</summary>
    CiphertextTooShort,

    /// <summary>The ciphertext's version is below the key's minimum decryption version.</summary>
    VersionTooOld,

    /// <summary>The version is above the key's latest version.</summary>
    VersionTooNew,

    /// <summary>The requested encryption version is below the key's minimum encryption version.</summary>
    VersionBelowMinEncryption,

    /// <summary>The version's material is destroyed or no longer part of the key.</summary>
    VersionDestroyed,

    /// <summary>The ciphertext failed authentication: tampered, truncated or made with another key.</summary>
    DecryptionFailed,

    /// <summary>An encrypt item has no plaintext.</summary>
    PlaintextMissing,

    /// <summary>A decrypt or rewrap item has no ciphertext.</summary>
    CiphertextMissing,

    /// <summary>An encrypt item gave a nonce, which only convergent keys use (not supported).</summary>
    NonceNotSupported,
}
