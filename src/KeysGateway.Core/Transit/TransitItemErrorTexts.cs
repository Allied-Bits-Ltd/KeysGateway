using KeysGateway.Core.Translations;
using KeysGateway.Localization;

namespace KeysGateway.Core.Transit;

/// <summary>
/// The texts clients receive for a failed Transit item: Vault's own text where clients may match on it, the gateway's
/// (translatable) text for refusals Vault does not have.
/// </summary>
public static class TransitItemErrorTexts
{
    /// <summary>Describes why an item failed.</summary>
    /// <param name="error">The item error.</param>
    /// <param name="version">The key version the item failed with (requested, or read from the ciphertext).</param>
    /// <param name="encryptionSide">
    /// Whether a version error concerns the version to encrypt with (encrypt, datakey, the target of rewrap) rather than
    /// the version of a ciphertext (decrypt, the source of rewrap).
    /// </param>
    /// <returns>The message.</returns>
    public static LocalizedMessage Describe(TransitItemError error, int version, bool encryptionSide) => error switch
    {
        TransitItemError.BadCiphertextPrefix => Fixed("invalid ciphertext: no prefix"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.BadCiphertextVersion => Fixed("invalid ciphertext: version number could not be decoded"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.BadCiphertextBase64 => Fixed("invalid ciphertext: could not decode base64"), // fixed text: Vault-compatible error that clients match on

        // As Vault: a payload shorter than a nonce is a length error; a longer one without a whole tag fails authentication.
        TransitItemError.CiphertextTooShort => Fixed("invalid ciphertext length"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.DecryptionFailed => Fixed("cipher: message authentication failed"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionTooOld when !encryptionSide => Fixed("ciphertext or signature version is disallowed by policy (too old)"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionTooOld => new LocalizedMessage(c => CoreMessages.TransitEncryptionVersionBelowMinDecryption.Filled(c, version)),
        TransitItemError.VersionTooNew when !encryptionSide => Fixed("invalid ciphertext: version is too new"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionTooNew => Fixed("requested version for encryption is higher than the latest key version"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionBelowMinEncryption when version < 0 => Fixed("requested version for encryption is negative"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionBelowMinEncryption => Fixed("requested version for encryption is less than the minimum encryption key version"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.VersionDestroyed => new LocalizedMessage(c => CoreMessages.TransitVersionNotAvailable.Filled(c, version)),
        TransitItemError.PlaintextMissing => Fixed("missing plaintext to encrypt"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.CiphertextMissing => Fixed("missing ciphertext to decrypt"), // fixed text: Vault-compatible error that clients match on
        TransitItemError.NonceNotSupported => new LocalizedMessage(c => CoreMessages.TransitSettingNotSupported.Filled(c, "nonce")),
        _ => new LocalizedMessage(c => CoreMessages.RequestFailed.GetValue(c)),
    };

    private static LocalizedMessage Fixed(string text) => new(_ => text);
}
