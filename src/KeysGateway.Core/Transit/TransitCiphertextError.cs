namespace KeysGateway.Core.Transit;

/// <summary>Why a Transit ciphertext string could not be read.</summary>
public enum TransitCiphertextError
{
    /// <summary>No error.</summary>
    None,

    /// <summary>The text does not start with <c>vault:v</c>.</summary>
    NoPrefix,

    /// <summary>The key version is missing, not a plain positive decimal number, or out of range.</summary>
    BadVersion,

    /// <summary>The payload is not standard padded Base64 (line breaks inside it are skipped, as Vault does).</summary>
    BadBase64,

    /// <summary>The payload is shorter than a nonce.</summary>
    TooShort,
}
