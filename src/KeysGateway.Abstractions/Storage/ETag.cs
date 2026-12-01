namespace KeysGateway.Storage;

/// <summary>
/// A concurrency tag: changes on every successful write of a document.
/// </summary>
/// <param name="Version">The version number.</param>
public readonly record struct ETag(long Version);
