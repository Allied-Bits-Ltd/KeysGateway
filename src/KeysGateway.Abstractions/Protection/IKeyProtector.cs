namespace KeysGateway.Protection;

/// <summary>
/// Protects data encryption keys (DEKs) with a key-encryption key (KEK) held by a key service such as AWS KMS or
/// Azure Key Vault. The KEK never leaves the key service.
/// </summary>
public interface IKeyProtector
{
    /// <summary>Gets the capabilities of this protector.</summary>
    ProtectorCapabilities Capabilities { get; }

    /// <summary>Wraps a DEK.</summary>
    /// <param name="dek">The plaintext DEK.</param>
    /// <param name="context">The context bound to the wrapped key (for example, a KMS encryption context).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The wrapped key.</returns>
    Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken);

    /// <summary>Unwraps a DEK. Fails if the context does not match the one used for wrapping.</summary>
    /// <param name="wrapped">The wrapped key.</param>
    /// <param name="context">The context used for wrapping.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The plaintext DEK, which the caller must dispose.</returns>
    Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken);
}
