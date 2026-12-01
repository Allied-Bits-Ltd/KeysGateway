namespace KeysGateway.Core.Admin;

/// <summary>A KV secret re-created from its version records.</summary>
/// <param name="Mount">The mount path.</param>
/// <param name="Path">The secret path.</param>
/// <param name="Versions">The recovered version numbers.</param>
public sealed record RecoveredKvSecret(string Mount, string Path, IReadOnlyList<int> Versions);
