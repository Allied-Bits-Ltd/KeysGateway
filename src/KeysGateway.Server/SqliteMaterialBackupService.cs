using System.Diagnostics;
using System.Globalization;

using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// Backs up SQLite material stores on a schedule, keeps a bounded number of copies, and expires deleted records
/// (the store holds the only copy of the keys). A backup failure is logged as an error on every attempt; the age of the last good backup is logged too.
/// </summary>
internal sealed class SqliteMaterialBackupService : BackgroundService
{
    private readonly IReadOnlyList<SqliteMaterialBackup> backups;
    private readonly ILogger<SqliteMaterialBackupService> logger;

    public SqliteMaterialBackupService(IReadOnlyList<SqliteMaterialBackup> backups, ILogger<SqliteMaterialBackupService> logger)
    {
        this.backups = backups;
        this.logger = logger;
    }

    public static Task<string> BackupOnceAsync(SqliteMaterialBackup backup, DateTimeOffset now, CancellationToken ct)
        => BackupOnceAsync(backup, now, logger: null, ct);

    public static async Task<string> BackupOnceAsync(SqliteMaterialBackup backup, DateTimeOffset now, ILogger? logger, CancellationToken ct)
    {
        KeysGateway.Storage.Sqlite.OwnerOnlyFiles.CreateDirectory(backup.Directory);
        // The backend name keeps backups of different backends apart; retention only ever counts this backend's files.
        string file = Path.Combine(backup.Directory, $"material-{backup.Backend}-" + now.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture) + ".db");
        await backup.Store.BackupToAsync(file, ct).ConfigureAwait(false);

        // Retention counts and deletes only the backups recorded in the material database, which only the gateway
        // writes. A file someone else put in the directory, whatever its name or date, is never counted (so it cannot
        // push out a genuine backup) and never deleted.
        await backup.Store.RecordBackupAsync(Path.GetFullPath(file), now, ct).ConfigureAwait(false);
        // A trailing separator ("D:\backups\") must not make every recorded backup look like another folder's: then none
        // would ever be pruned, and copies of purged and destroyed keys would stay.
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(backup.Directory));
        StringComparison paths = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        IReadOnlyList<KeysGateway.Storage.Sqlite.SqliteBackupRecord> recorded = await backup.Store.ListBackupsAsync(ct).ConfigureAwait(false);
        List<KeysGateway.Storage.Sqlite.SqliteBackupRecord> own = recorded
            .Where(r => string.Equals(Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(Path.GetFullPath(r.Path)) ?? string.Empty), directory, paths)
                && IsScheduledName(Path.GetFileName(r.Path), backup.Backend))
            .ToList();
        foreach (KeysGateway.Storage.Sqlite.SqliteBackupRecord old in own.Skip(backup.Retention))
        {
            File.Delete(old.Path);
            await backup.Store.ForgetBackupAsync(old.Path, ct).ConfigureAwait(false);
            logger?.LogBackupPruned(old.Path, backup.Backend, backup.Retention);
        }

        if (logger is not null && logger.IsEnabled(LogLevel.Debug))
        {
            HashSet<string> known = new(own.Select(r => Path.GetFileName(r.Path)), StringComparer.Ordinal);
            int unrecorded = Directory.GetFiles(directory, $"material-{backup.Backend}-*.db")
                .Count(f => IsScheduledName(Path.GetFileName(f), backup.Backend) && !known.Contains(Path.GetFileName(f)));
            if (unrecorded > 0)
            {
                logger.LogBackupUnrecordedIgnored(directory, unrecorded, backup.Backend);
            }
        }

        return file;
    }

    // material-<backend>-yyyyMMddTHHmmssZ.db exactly, so other files in the directory are never pruned.
    internal static bool IsScheduledName(string fileName, string backend)
        => fileName.Length == $"material-{backend}-".Length + 16 + 3
            && fileName.StartsWith($"material-{backend}-", StringComparison.Ordinal)
            && DateTime.TryParseExact(fileName.AsSpan($"material-{backend}-".Length, 16), "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
            && fileName.EndsWith(".db", StringComparison.Ordinal);

    // Each backend runs on its own BackupInterval.
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
        => Task.WhenAll(backups.Select(backup => RunAsync(backup, stoppingToken)));

    private async Task RunAsync(SqliteMaterialBackup backup, CancellationToken stoppingToken)
    {
        logger.LogBackupScheduled(backup.Backend, backup.Interval.ToString("c", CultureInfo.InvariantCulture), backup.Directory, backup.Retention);
        using PeriodicTimer timer = new(backup.Interval);
        do
        {
            long started = Stopwatch.GetTimestamp();
            string step = "purge";
            try
            {
                int purged = await backup.Store.PurgeExpiredAsync(stoppingToken).ConfigureAwait(false);
                logger.LogBackupPurged(backup.Backend, purged, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                step = "backup";
                string file = await BackupOnceAsync(backup, DateTimeOffset.UtcNow, logger, stoppingToken).ConfigureAwait(false);
                logger.LogMaterialBackedUp(File: file);
                logger.LogBackupCompleted(backup.Backend, file, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
            {
                logger.LogMaterialBackupFailed(Database: backup.Store.DatabasePath, Error: ex.GetType().Name);
                logger.LogBackupFailedDetail(backup.Backend, step, Stopwatch.GetElapsedTime(started).TotalMilliseconds, ex.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }
}
