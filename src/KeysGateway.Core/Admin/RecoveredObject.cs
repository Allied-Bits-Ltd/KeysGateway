namespace KeysGateway.Core.Admin;

/// <summary>A managed object re-created from its sealed descriptor and marked Recovered.</summary>
/// <param name="Uid">The original object identifier (preserved).</param>
/// <param name="Kind">The object kind.</param>
/// <param name="State">The state recorded at creation (later transitions are not recoverable).</param>
/// <param name="Names">The names it holds after the rebuild.</param>
/// <param name="RecordId">The material record it points to.</param>
public sealed record RecoveredObject(string Uid, ManagedObjectKind Kind, ObjectState State, IReadOnlyList<string> Names, string RecordId);
