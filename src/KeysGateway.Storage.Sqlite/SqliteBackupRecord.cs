namespace KeysGateway.Storage.Sqlite;

/// <summary>A backup file recorded in a SQLite material database (see <see cref="SqliteMaterialStore.RecordBackupAsync"/>).</summary>
/// <param name="Path">The backup file's full path.</param>
/// <param name="Created">When the backup was made.</param>
public sealed record SqliteBackupRecord(string Path, DateTimeOffset Created)
{
    /// <summary>
    /// Gets the order in which the backup was recorded: higher is later. Records made before the sequence existed have 0.
    /// </summary>
    public long Sequence { get; init; }
}
