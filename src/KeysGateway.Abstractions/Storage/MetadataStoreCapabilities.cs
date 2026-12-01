namespace KeysGateway.Storage;

/// <summary>
/// The capabilities of an <see cref="IMetadataStore"/>.
/// </summary>
/// <param name="ProviderName">A short provider name for diagnostics, for example "sqlite".</param>
/// <param name="MultiWriter">Whether several gateway hosts may write concurrently.</param>
/// <param name="IsProductionGrade">Whether the store may be used in Production mode (the in-memory store is not).</param>
public sealed record MetadataStoreCapabilities(string ProviderName, bool MultiWriter, bool IsProductionGrade);
