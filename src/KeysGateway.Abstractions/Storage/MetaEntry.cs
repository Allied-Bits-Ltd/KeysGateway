namespace KeysGateway.Storage;

/// <summary>
/// A stored metadata document with its concurrency tag.
/// </summary>
/// <param name="Key">The key.</param>
/// <param name="Document">The document.</param>
/// <param name="ETag">The concurrency tag of this version.</param>
public sealed record MetaEntry(MetaKey Key, MetaDocument Document, ETag ETag);
