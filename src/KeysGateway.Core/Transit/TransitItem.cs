namespace KeysGateway.Core.Transit;

/// <summary>
/// One item of a Transit encrypt, decrypt or rewrap request (a single request is a batch of one).
/// </summary>
/// <remarks>The caller owns <see cref="Plaintext"/> and disposes it after the call.</remarks>
public sealed record TransitItem
{
    /// <summary>Gets the data to encrypt, or <see langword="null"/>.</summary>
    public KeyMaterial? Plaintext { get; init; }

    /// <summary>Gets the ciphertext to decrypt or rewrap, or <see langword="null"/>.</summary>
    public string? Ciphertext { get; init; }

    /// <summary>
    /// Gets the length of the request's context in bytes. Only logged; keys without derivation ignore the context, as
    /// Vault does.
    /// </summary>
    public int ContextLength { get; init; }

    /// <summary>Gets a value indicating whether the request gave a non-empty nonce (not supported).</summary>
    public bool HasNonce { get; init; }

    /// <summary>
    /// Gets the key version to encrypt with (encrypt, and the target of rewrap), or <see langword="null"/> or 0 for the
    /// latest version.
    /// </summary>
    public int? KeyVersion { get; init; }

    /// <summary>Gets the client's reference for the item, echoed in the result.</summary>
    public string? Reference { get; init; }
}
