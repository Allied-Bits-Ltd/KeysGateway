namespace KeysGateway.Server.Configuration;

/// <summary>A metadata store.</summary>
public sealed class MetadataStoreConfiguration
{
    /// <summary>Gets or sets the type: <c>Sqlite</c> or <c>InMemory</c> (development only).</summary>
    public string Type { get; set; } = "Sqlite";

    /// <summary>Gets or sets the SQLite database path (local disk only).</summary>
    public string? Path { get; set; }
}
