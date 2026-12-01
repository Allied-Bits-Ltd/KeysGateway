namespace KeysGateway.Storage;

/// <summary>
/// A protected-material record. It never contains plaintext.
/// </summary>
/// <param name="FormatVersion">The record format version.</param>
/// <param name="Payload">The serialized protected record (envelope header, wrapped DEK, nonce, ciphertext and tag).</param>
public sealed record ProtectedRecord(int FormatVersion, ReadOnlyMemory<byte> Payload);
