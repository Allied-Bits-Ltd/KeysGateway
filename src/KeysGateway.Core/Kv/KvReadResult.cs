namespace KeysGateway.Core.Kv;

/// <summary>
/// The result of reading a KV secret version. Dispose it to zero the data.
/// </summary>
/// <param name="Version">The version metadata.</param>
/// <param name="Data">The secret data (the JSON object written by the client), or <see langword="null"/> if the version is deleted or destroyed.</param>
/// <param name="CustomMetadata">The secret's custom metadata.</param>
public sealed record KvReadResult(KvVersionMetadata Version, KeyMaterial? Data, IReadOnlyDictionary<string, string>? CustomMetadata) : IDisposable
{
    /// <inheritdoc/>
    public void Dispose() => Data?.Dispose();
}
