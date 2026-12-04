using System.Runtime.CompilerServices;
using KeysGateway.Core.Translations;
using KeysGateway.Storage;

namespace KeysGateway.Core.Storage.InMemory;

/// <summary>
/// A thread-safe, non-durable <see cref="IMetadataStore"/> for tests and development. It is not production grade.
/// </summary>
/// <remarks>
/// All operations are serialized by one lock, so reads and queries always observe the latest committed write.
/// Byte buffers and index dictionaries are copied on the way in and on the way out.
/// </remarks>
public sealed class InMemoryMetadataStore : IMetadataStore
{
    private static readonly MetadataStoreCapabilities StoreCapabilities = new("in-memory", MultiWriter: false, IsProductionGrade: false);

    private readonly Lock sync = new();
    private readonly Dictionary<string, SortedDictionary<string, StoredDocument>> partitions = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <inheritdoc/>
    public MetadataStoreCapabilities Capabilities => StoreCapabilities;

    /// <inheritdoc/>
    public Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        StoredDocument stored = StoredDocument.From(document, version: 1);
        lock (sync)
        {
            SortedDictionary<string, StoredDocument> partition = GetPartition(key.Partition, create: true)!;
            if (!partition.TryAdd(key.Key, stored))
            {
                Logger.LogInMemoryMetadataOperation(nameof(TryInsertAsync), key.Key, key.Partition.Namespace.Value, "exists");
                return Task.FromResult<ETag?>(null);
            }
        }

        Logger.LogInMemoryMetadataOperation(nameof(TryInsertAsync), key.Key, key.Partition.Namespace.Value, "inserted");
        return Task.FromResult<ETag?>(new ETag(1));
    }

    /// <inheritdoc/>
    public Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        StoredDocument? stored;
        lock (sync)
        {
            SortedDictionary<string, StoredDocument>? partition = GetPartition(key.Partition, create: false);
            if (partition is null || !partition.TryGetValue(key.Key, out stored))
            {
                Logger.LogInMemoryMetadataOperation(nameof(GetAsync), key.Key, key.Partition.Namespace.Value, "absent");
                return Task.FromResult<MetaEntry?>(null);
            }
        }

        Logger.LogInMemoryMetadataOperation(nameof(GetAsync), key.Key, key.Partition.Namespace.Value, "found");
        return Task.FromResult<MetaEntry?>(stored.ToEntry(key));
    }

    /// <inheritdoc/>
    public Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        long newVersion = expected.Version + 1;
        StoredDocument replacement = StoredDocument.From(document, newVersion);
        lock (sync)
        {
            SortedDictionary<string, StoredDocument>? partition = GetPartition(key.Partition, create: false);
            if (partition is null || !partition.TryGetValue(key.Key, out StoredDocument? current) || current.Version != expected.Version)
            {
                Logger.LogInMemoryMetadataOperation(nameof(TryReplaceAsync), key.Key, key.Partition.Namespace.Value, "precondition-failed");
                return Task.FromResult<ETag?>(null);
            }

            partition[key.Key] = replacement;
        }

        Logger.LogInMemoryMetadataOperation(nameof(TryReplaceAsync), key.Key, key.Partition.Namespace.Value, "replaced");
        return Task.FromResult<ETag?>(new ETag(newVersion));
    }

    /// <inheritdoc/>
    public IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (partition.Namespace.IsDefault)
        {
            throw new ArgumentException(CoreMessages.PartitionUninitialized.CurrentValue, nameof(partition));
        }

        if (page.Limit < 1)
        {
            throw new ArgumentException(CoreMessages.PageUninitialized.CurrentValue, nameof(page));
        }

        return QueryIteratorAsync(partition, filter, page, cancellationToken);
    }

    private async IAsyncEnumerable<MetaEntry> QueryIteratorAsync(
        MetaPartition partition,
        MetaFilter filter,
        MetaPage page,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        List<KeyValuePair<string, StoredDocument>> matches = new();
        lock (sync)
        {
            SortedDictionary<string, StoredDocument>? documents = GetPartition(partition, create: false);
            if (documents is not null)
            {
                foreach (KeyValuePair<string, StoredDocument> pair in documents)
                {
                    if (matches.Count >= page.Limit)
                    {
                        break;
                    }

                    if ((page.AfterKey is null || string.CompareOrdinal(pair.Key, page.AfterKey) > 0)
                        && pair.Key.StartsWith(filter.KeyPrefix, StringComparison.Ordinal)
                        && pair.Value.Matches(filter.IndexEquals))
                    {
                        matches.Add(pair);
                    }
                }
            }
        }

        Logger.LogInMemoryMetadataQuery(partition.Namespace.Value, filter.KeyPrefix, filter.IndexEquals.Count, page.AfterKey ?? "-", matches.Count);
        foreach (KeyValuePair<string, StoredDocument> match in matches)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return match.Value.ToEntry(new MetaKey(partition, match.Key));
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    private SortedDictionary<string, StoredDocument>? GetPartition(MetaPartition partition, bool create)
    {
        string ns = partition.Namespace.Value;
        if (!partitions.TryGetValue(ns, out SortedDictionary<string, StoredDocument>? documents) && create)
        {
            documents = new SortedDictionary<string, StoredDocument>(StringComparer.Ordinal);
            partitions.Add(ns, documents);
        }

        return documents;
    }

    private sealed record StoredDocument(byte[] Body, Dictionary<string, string> Index, long Version)
    {
        public static StoredDocument From(MetaDocument document, long version)
        {
            if (document.Index is null)
            {
                throw new ArgumentException(CoreMessages.DocumentIndexRequired.CurrentValue, nameof(document));
            }

            return new StoredDocument(document.Body.ToArray(), CopyIndex(document.Index), version);
        }

        public bool Matches(IReadOnlyDictionary<string, string> conditions)
        {
            foreach (KeyValuePair<string, string> condition in conditions)
            {
                if (!Index.TryGetValue(condition.Key, out string? value) || !string.Equals(value, condition.Value, StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }

        public MetaEntry ToEntry(MetaKey key)
            => new(key, new MetaDocument((byte[])Body.Clone(), new Dictionary<string, string>(Index, StringComparer.Ordinal)), new ETag(Version));

        private static Dictionary<string, string> CopyIndex(IReadOnlyDictionary<string, string> index)
        {
            Dictionary<string, string> copy = new(index.Count, StringComparer.Ordinal);
            foreach (KeyValuePair<string, string> pair in index)
            {
                if (pair.Key is null || pair.Value is null)
                {
                    throw new ArgumentException(CoreMessages.IndexFieldsNull.CurrentValue, nameof(index));
                }

                copy.Add(pair.Key, pair.Value);
            }

            return copy;
        }
    }
}
