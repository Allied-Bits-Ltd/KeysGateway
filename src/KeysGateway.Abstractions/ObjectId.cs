using System.Security.Cryptography;
using KeysGateway.Translations;

namespace KeysGateway;

/// <summary>
/// The gateway-assigned unique identifier of a managed object: a random 128-bit value, opaque, never reused,
/// and stable forever (KMIP Unique Identifier).
/// </summary>
public readonly record struct ObjectId
{
    private readonly string? value;

    private ObjectId(string value) => this.value = value;

    /// <summary>Gets the identifier as 26 lowercase base32 characters.</summary>
    /// <exception cref="InvalidOperationException">The value is the uninitialized default.</exception>
    public string Value => value ?? throw new InvalidOperationException(AbstractionsMessages.UninitializedIdentifier.Filled(nameof(ObjectId)));

    /// <summary>Gets a value indicating whether this is the uninitialized default value.</summary>
    public bool IsDefault => value is null;

    /// <summary>Creates a new random identifier.</summary>
    /// <returns>The identifier.</returns>
    public static ObjectId New() => new(RandomId.New());

    /// <summary>Parses an identifier.</summary>
    /// <param name="value">The text.</param>
    /// <param name="id">The identifier, if valid.</param>
    /// <returns><see langword="true"/> if the text is a valid identifier.</returns>
    public static bool TryParse(string? value, out ObjectId id)
    {
        id = RandomId.IsValid(value) ? new ObjectId(value!) : default;
        return !id.IsDefault;
    }

    /// <inheritdoc/>
    public override string ToString() => value ?? string.Empty;
}
