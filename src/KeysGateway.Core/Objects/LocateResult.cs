using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// The result of a locate query.
/// </summary>
/// <param name="Ids">The matching identifiers, in ascending identifier order, after offset and limit.</param>
/// <param name="TotalMatches">The total number of matches before offset and limit.</param>
public sealed record LocateResult(IReadOnlyList<ObjectId> Ids, int TotalMatches);
