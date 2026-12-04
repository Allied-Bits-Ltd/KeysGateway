using System.Security.Cryptography;
using KeysGateway.Translations;

namespace KeysGateway;

/// <summary>
/// The identifier of an immutable material record in an <see cref="Storage.IMaterialStore"/>: a random 128-bit value.
/// </summary>
public readonly record struct MaterialRecordId
{
    private readonly string? value;

    private MaterialRecordId(string value) => this.value = value;

    /// <summary>Gets the identifier as 26 lowercase base32 characters.</summary>
    /// <exception cref="InvalidOperationException">The value is the uninitialized default.</exception>
    public string Value => value ?? throw new InvalidOperationException(AbstractionsMessages.UninitializedIdentifier.Filled(nameof(MaterialRecordId)));

    /// <summary>Gets a value indicating whether this is the uninitialized default value.</summary>
    public bool IsDefault => value is null;

    /// <summary>Creates a new random identifier.</summary>
    /// <returns>The identifier.</returns>
    public static MaterialRecordId New() => new(RandomId.New());

    /// <summary>Parses an identifier.</summary>
    /// <param name="value">The text.</param>
    /// <param name="id">The identifier, if valid.</param>
    /// <returns><see langword="true"/> if the text is a valid identifier.</returns>
    public static bool TryParse(string? value, out MaterialRecordId id)
    {
        id = RandomId.IsValid(value) ? new MaterialRecordId(value!) : default;
        return !id.IsDefault;
    }

    /// <inheritdoc/>
    public override string ToString() => value ?? string.Empty;
}
