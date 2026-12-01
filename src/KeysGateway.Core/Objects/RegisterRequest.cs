using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// A request to register client-supplied material (KMIP Register, Vault write).
/// </summary>
public sealed record RegisterRequest
{
    /// <summary>Gets the kind.</summary>
    public required ManagedObjectKind Kind { get; init; }

    /// <summary>Gets the material. The service copies it; the caller keeps ownership.</summary>
    public required KeyMaterial Material { get; init; }

    /// <summary>Gets the algorithm, for example "AES".</summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>Gets the cryptographic length in bits.</summary>
    public int? LengthBits { get; init; }

    /// <summary>Gets the usage mask.</summary>
    public int? UsageMask { get; init; }

    /// <summary>Gets the names.</summary>
    public IReadOnlyList<string> Names { get; init; } = [];

    /// <summary>Gets the object groups.</summary>
    public IReadOnlyList<string> Groups { get; init; } = [];

    /// <summary>Gets the requested activation date; if it is not in the future the object starts Active.</summary>
    public DateTimeOffset? ActivationDate { get; init; }

    /// <summary>Gets protocol-specific attributes to preserve (see <see cref="ManagedObject.ProtocolAttributes"/>).</summary>
    public IReadOnlyDictionary<string, string> ProtocolAttributes { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);
}
