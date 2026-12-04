using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// Keyset paging for metadata queries.
/// </summary>
public readonly record struct MetaPage
{
    /// <summary>The largest page size a store must support.</summary>
    public const int MaxLimit = 10000;

    /// <summary>Initializes a new instance of the <see cref="MetaPage"/> struct.</summary>
    /// <param name="afterKey">Return only keys greater than this key (ordinal), or <see langword="null"/> to start at the beginning.</param>
    /// <param name="limit">The maximum number of entries to return: 1 to <see cref="MaxLimit"/>.</param>
    public MetaPage(string? afterKey, int limit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, MaxLimit);
        if (afterKey is not null && !MetaKey.IsValidKey(afterKey))
        {
            throw new ArgumentException(AbstractionsMessages.InvalidKey.CurrentValue, nameof(afterKey));
        }

        AfterKey = afterKey;
        Limit = limit;
    }

    /// <summary>Gets the key after which the page starts.</summary>
    public string? AfterKey { get; }

    /// <summary>Gets the maximum number of entries.</summary>
    public int Limit { get; }
}
