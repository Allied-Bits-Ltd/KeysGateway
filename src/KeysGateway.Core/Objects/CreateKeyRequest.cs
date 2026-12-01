namespace KeysGateway.Core.Objects;

/// <summary>
/// A request to generate a new symmetric key on the gateway (KMIP Create).
/// </summary>
public sealed record CreateKeyRequest
{
    /// <summary>Gets the algorithm. Only "AES" is supported.</summary>
    public required string Algorithm { get; init; }

    /// <summary>Gets the key length in bits: 128, 192 or 256.</summary>
    public required int LengthBits { get; init; }

    /// <summary>Gets the usage mask.</summary>
    public int? UsageMask { get; init; }

    /// <summary>Gets the names.</summary>
    public IReadOnlyList<string> Names { get; init; } = [];

    /// <summary>Gets the object groups.</summary>
    public IReadOnlyList<string> Groups { get; init; } = [];

    /// <summary>Gets the requested activation date; if it is not in the future the key starts Active.</summary>
    public DateTimeOffset? ActivationDate { get; init; }

    /// <summary>Gets protocol-specific attributes to preserve.</summary>
    public IReadOnlyDictionary<string, string> ProtocolAttributes { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);
}
