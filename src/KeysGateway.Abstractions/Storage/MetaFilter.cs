using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// A metadata query filter: a key prefix plus equality conditions on indexed fields, all of which must match.
/// </summary>
public sealed record MetaFilter
{
    /// <summary>Initializes a new instance of the <see cref="MetaFilter"/> class.</summary>
    /// <param name="keyPrefix">The key prefix, for example <c>obj:</c>; empty for all keys. Same alphabet as <see cref="MetaKey"/>.</param>
    /// <param name="indexEquals">Indexed field values that must match exactly.</param>
    public MetaFilter(string keyPrefix, IReadOnlyDictionary<string, string> indexEquals)
    {
        if (!MetaKey.IsValidKey(keyPrefix, allowEmpty: true))
        {
            throw new ArgumentException(AbstractionsMessages.InvalidKeyPrefix.CurrentValue, nameof(keyPrefix));
        }

        ArgumentNullException.ThrowIfNull(indexEquals);
        KeyPrefix = keyPrefix;
        IndexEquals = indexEquals;
    }

    /// <summary>Gets the key prefix.</summary>
    public string KeyPrefix { get; }

    /// <summary>Gets indexed field values that must match exactly.</summary>
    public IReadOnlyDictionary<string, string> IndexEquals { get; }
}
