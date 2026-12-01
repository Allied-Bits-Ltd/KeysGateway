namespace KeysGateway.Storage;

/// <summary>
/// A metadata document: an opaque, integrity-protected body plus indexed fields used by queries.
/// </summary>
/// <param name="Body">The serialized document, including its MAC.</param>
/// <param name="Index">Indexed fields (for example kind, state, keyed name hashes). Values must not reveal secrets.</param>
public sealed record MetaDocument(ReadOnlyMemory<byte> Body, IReadOnlyDictionary<string, string> Index);
