namespace KeysGateway.Core.Admin;

/// <summary>A Transit key re-created from its version records.</summary>
/// <param name="Mount">The mount path.</param>
/// <param name="Name">The key name.</param>
/// <param name="Versions">The recovered version numbers.</param>
public sealed record RecoveredTransitKey(string Mount, string Name, IReadOnlyList<int> Versions);
