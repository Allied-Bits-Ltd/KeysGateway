namespace KeysGateway.Storage;

/// <summary>
/// Stores small mutable metadata documents and index entries. Implementations must provide atomic
/// create-if-absent, compare-and-swap, and reads and queries that always observe the latest committed write.
/// </summary>
/// <remarks>
/// Implementations: in-memory (tests and development only), SQLite (first release, single host) and,
/// later, PostgreSQL. Documents are opaque and integrity-protected by the core service; the store is not trusted
/// for integrity.
/// </remarks>
public interface IMetadataStore
{
    /// <summary>Gets the capabilities of this store.</summary>
    MetadataStoreCapabilities Capabilities { get; }

    /// <summary>Inserts a document if no document exists under the key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="document">The document.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new entry's tag, or <see langword="null"/> if a document already exists.</returns>
    Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken);

    /// <summary>Reads a document.</summary>
    /// <param name="key">The key.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The entry, or <see langword="null"/> if none exists.</returns>
    Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken);

    /// <summary>Replaces a document if its current tag equals <paramref name="expected"/> (compare-and-swap).</summary>
    /// <param name="key">The key.</param>
    /// <param name="document">The new document.</param>
    /// <param name="expected">The tag the caller read.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new tag, or <see langword="null"/> if the document changed or no longer exists.</returns>
    Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken);

    /// <summary>
    /// Queries the documents of a partition, ordered by key, with keyset paging.
    /// </summary>
    /// <param name="partition">The partition.</param>
    /// <param name="filter">The filter.</param>
    /// <param name="page">The page.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The matching entries, in ascending key order.</returns>
    IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken);
}
