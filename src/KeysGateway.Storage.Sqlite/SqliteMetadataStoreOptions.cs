namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// Options for <see cref="SqliteMetadataStore"/>.
/// </summary>
public sealed record SqliteMetadataStoreOptions
{
    /// <summary>The default busy timeout, in milliseconds.</summary>
    public const int DefaultBusyTimeoutMilliseconds = 5000;

    /// <summary>Gets the path of the database file. It must be on a local disk, not a network share.</summary>
    public required string Path { get; init; }

    /// <summary>
    /// Gets how long a connection waits for another writer to release the database lock before the operation fails
    /// with <see cref="StorageUnavailableException"/>, in milliseconds. Keep it below the request deadline.
    /// </summary>
    public int BusyTimeoutMilliseconds { get; init; } = DefaultBusyTimeoutMilliseconds;

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material, secret values or credentials.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
}
