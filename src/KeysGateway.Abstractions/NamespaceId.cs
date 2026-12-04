using System.Security.Cryptography;
using KeysGateway.Translations;

namespace KeysGateway;

/// <summary>
/// The identifier of a gateway namespace: the unit of tenancy, name uniqueness and backend selection.
/// </summary>
/// <remarks>
/// Namespace identifiers are 1 to 63 characters: lowercase ASCII letters, digits and single '-' separators,
/// starting with a letter and not ending with '-'.
/// They appear in storage keys and cloud resource names, so the alphabet is deliberately small.
/// </remarks>
public readonly record struct NamespaceId
{
    /// <summary>The maximum length of a namespace identifier.</summary>
    public const int MaxLength = 63;

    private readonly string? value;

    private NamespaceId(string value) => this.value = value;

    /// <summary>Gets the identifier.</summary>
    /// <exception cref="InvalidOperationException">The value is the uninitialized default.</exception>
    public string Value => value ?? throw new InvalidOperationException(AbstractionsMessages.UninitializedIdentifier.Filled(nameof(NamespaceId)));

    /// <summary>Gets a value indicating whether this is the uninitialized default value.</summary>
    public bool IsDefault => value is null;

    /// <summary>Parses a namespace identifier.</summary>
    /// <param name="value">The text.</param>
    /// <param name="id">The identifier, if valid.</param>
    /// <returns><see langword="true"/> if the text is a valid namespace identifier.</returns>
    public static bool TryParse(string? value, out NamespaceId id)
    {
        id = default;
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength || value[0] < 'a' || value[0] > 'z'
            || value[^1] == '-' || value.Contains("--", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in value)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            {
                return false;
            }
        }

        id = new NamespaceId(value);
        return true;
    }

    /// <summary>Parses a namespace identifier.</summary>
    /// <param name="value">The text.</param>
    /// <returns>The identifier.</returns>
    /// <exception cref="FormatException">The text is not a valid namespace identifier.</exception>
    public static NamespaceId Parse(string value)
        => TryParse(value, out NamespaceId id) ? id : throw new FormatException(AbstractionsMessages.InvalidNamespaceIdentifier.CurrentValue);

    /// <inheritdoc/>
    public override string ToString() => value ?? string.Empty;
}
