using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// A scheduled backup of a SQLite material store, a safeguard for a store that holds the only copy of the keys.
/// </summary>
/// <param name="Backend">The backend name (part of the backup file names).</param>
/// <param name="Store">The store.</param>
/// <param name="Directory">The backup directory.</param>
/// <param name="Interval">The backup interval.</param>
/// <param name="Retention">The number of backups kept.</param>
internal sealed record SqliteMaterialBackup(string Backend, SqliteMaterialStore Store, string Directory, TimeSpan Interval, int Retention);
