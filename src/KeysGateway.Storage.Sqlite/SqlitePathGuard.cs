namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// Best-effort detection of database paths on network file systems, where SQLite locking is unreliable.
/// </summary>
/// <remarks>
/// Detects Windows UNC paths and mapped network drives, and Linux mounts of common network file system types
/// (from <c>/proc/mounts</c>). It cannot detect every case (for example, a network volume mounted into a local
/// folder on Windows, or file systems not listed); the documentation remains the authoritative rule.
/// </remarks>
internal static class SqlitePathGuard
{
    private static readonly HashSet<string> NetworkFileSystems = new(StringComparer.Ordinal)
    {
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "ncpfs", "afs", "9p", "fuse.sshfs", "glusterfs", "ceph", "lustre", "davfs", "fuse.rclone",
    };

    /// <summary>Throws if the path is recognizably on a network file system.</summary>
    /// <param name="fullPath">The absolute path of the database file.</param>
    /// <exception cref="ArgumentException">The path is on a network file system.</exception>
    public static void EnsureLocal(string fullPath)
    {
        if (IsNetworkPath(fullPath))
        {
            throw new ArgumentException(
                "The SQLite database must be on a local disk; network file systems (SMB, NFS) are not supported because their locking is unreliable.",
                nameof(fullPath));
        }
    }

    /// <summary>Checks whether the path is recognizably on a network file system.</summary>
    /// <param name="fullPath">The absolute path.</param>
    /// <returns><see langword="true"/> if the path is on a network file system.</returns>
    public static bool IsNetworkPath(string fullPath)
    {
        if (OperatingSystem.IsWindows())
        {
            return IsWindowsNetworkPath(fullPath);
        }

        return OperatingSystem.IsLinux() && IsLinuxNetworkPath(fullPath);
    }

    private static bool IsWindowsNetworkPath(string fullPath)
    {
        string path = fullPath.Replace('/', '\\');
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            path = path[4..];
        }
        else if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        try
        {
            string? root = Path.GetPathRoot(path);
            return !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsLinuxNetworkPath(string fullPath)
    {
        string[] mounts;
        try
        {
            mounts = File.ReadAllLines("/proc/mounts");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        string bestMount = string.Empty;
        string bestType = string.Empty;
        foreach (string line in mounts)
        {
            string[] parts = line.Split(' ');
            if (parts.Length < 3)
            {
                continue;
            }

            string mountPoint = parts[1].Replace("\\040", " ", StringComparison.Ordinal);
            bool contains = string.Equals(mountPoint, "/", StringComparison.Ordinal)
                || string.Equals(fullPath, mountPoint, StringComparison.Ordinal)
                || fullPath.StartsWith(mountPoint + "/", StringComparison.Ordinal);
            if (contains && mountPoint.Length >= bestMount.Length)
            {
                bestMount = mountPoint;
                bestType = parts[2];
            }
        }

        return NetworkFileSystems.Contains(bestType) || bestType.StartsWith("nfs", StringComparison.Ordinal);
    }
}
