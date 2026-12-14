namespace KeysGateway.Core.Transit;

/// <summary>The result of one item of a Transit encrypt, decrypt or rewrap request.</summary>
/// <param name="Ciphertext">The ciphertext (encrypt, rewrap), or <see langword="null"/>.</param>
/// <param name="Plaintext">The decrypted data (decrypt), or <see langword="null"/>; the caller disposes it.</param>
/// <param name="KeyVersion">The key version used, or 0 when the item failed before a version was known.</param>
/// <param name="Reference">The item's reference, echoed.</param>
/// <param name="Error">Why the item failed, or <see cref="TransitItemError.None"/>.</param>
public sealed record TransitItemResult(string? Ciphertext, KeyMaterial? Plaintext, int KeyVersion, string? Reference, TransitItemError Error)
{
    /// <summary>Prints the lengths, the key version, the reference and the error, never the ciphertext or the data.</summary>
    /// <param name="builder">The builder to append to.</param>
    /// <returns><see langword="true"/> when members were printed.</returns>
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"CiphertextLength = {Ciphertext?.Length ?? 0}, PlaintextLength = {Plaintext?.Length ?? 0}, KeyVersion = {KeyVersion}, Reference = {Reference}, Error = {Error}");
        return true;
    }
}
