namespace KeysGateway.Protection;

/// <summary>
/// A wrapped DEK, together with what is needed to unwrap it.
/// </summary>
/// <param name="ProviderName">The provider that wrapped the key.</param>
/// <param name="KeyId">The KEK identifier, including its version where the provider has versions.</param>
/// <param name="Algorithm">The wrapping algorithm, for example "SYMMETRIC_DEFAULT" or "RSA-OAEP-256".</param>
/// <param name="Ciphertext">The wrapped key.</param>
public sealed record WrappedKey(string ProviderName, string KeyId, string Algorithm, ReadOnlyMemory<byte> Ciphertext);
