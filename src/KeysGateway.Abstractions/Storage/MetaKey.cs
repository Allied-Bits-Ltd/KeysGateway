using KeysGateway.Translations;

namespace KeysGateway.Storage;

/// <summary>
/// The key of a metadata document within a partition, for example <c>obj:{uid}</c> or <c>name:{hash}:g1</c>.
/// </summary>
/// <remarks>
/// Keys use a restricted alphabet (ASCII letters, digits and <c>:</c> <c>-</c> <c>_</c> <c>.</c> <c>=</c>), are
/// 1 to 512 characters long, and contain no <c>..</c>, so no store can interpret them as paths or patterns.
/// </remarks>
public readonly record struct MetaKey
{
    /// <summary>The maximum key length.</summary>
    public const int MaxLength = 512;

    /// <summary>Initializes a new instance of the <see cref="MetaKey"/> struct.</summary>
    /// <param name="partition">The partition.</param>
    /// <param name="key">The key within the partition.</param>
    public MetaKey(MetaPartition partition, string key)
    {
        if (partition.Namespace.IsDefault)
        {
            throw new ArgumentException(AbstractionsMessages.PartitionUninitialized.CurrentValue, nameof(partition));
        }

        if (!IsValidKey(key))
        {
            throw new ArgumentException(AbstractionsMessages.InvalidMetadataKey.CurrentValue, nameof(key));
        }

        Partition = partition;
        Key = key;
    }

    /// <summary>Gets the partition.</summary>
    public MetaPartition Partition { get; }

    /// <summary>Gets the key within the partition.</summary>
    public string Key { get; }

    /// <summary>Checks whether a string is a valid key, or a valid key prefix when <paramref name="allowEmpty"/> is set.</summary>
    /// <param name="key">The key.</param>
    /// <param name="allowEmpty">Whether the empty string is accepted (for prefixes).</param>
    /// <returns><see langword="true"/> if valid.</returns>
    public static bool IsValidKey(string? key, bool allowEmpty = false)
    {
        if (key is null || key.Length > MaxLength || (key.Length == 0 && !allowEmpty) || key.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in key)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is ':' or '-' or '_' or '.' or '='))
            {
                return false;
            }
        }

        return true;
    }
}
