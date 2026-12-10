namespace KeysGateway.Storage.Sqlite;

/// <summary>
/// Restricts files the gateway writes (databases, backups, reports) to the owning account: mode 0600 for files and 0700
/// for directories on Linux and macOS (they hold wrapped key material or names). On Windows the
/// files inherit the ACL of their directory; place them in a directory only the service account can read.
/// </summary>
public static class OwnerOnlyFiles
{
    private const UnixFileMode FileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode DirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    /// <summary>Restricts an existing file to its owner (no effect on Windows).</summary>
    /// <param name="path">The file.</param>
    public static void Restrict(string path)
    {
        if (!OperatingSystem.IsWindows() && File.Exists(path))
        {
            File.SetUnixFileMode(path, FileMode);
        }
    }

    /// <summary>Creates a directory (and its parents) that only the owner can open; an existing directory is left as it is.</summary>
    /// <param name="path">The directory.</param>
    public static void CreateDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            // Directory.CreateDirectory applies the mode only to the last directory; create each missing parent
            // explicitly so that none of them is left at the default 0755.
            string? parent = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(parent))
            {
                CreateDirectory(parent);
            }

            Directory.CreateDirectory(path, DirectoryMode);
        }
    }

    /// <summary>
    /// Creates a new, empty file readable only by its owner, failing if anything (including a dangling symbolic link)
    /// already exists at the path. Backups are written into such a file.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <exception cref="IOException">Something already exists at the path.</exception>
    public static void CreateEmpty(string path)
    {
        FileStreamOptions options = new() { Mode = System.IO.FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = FileMode;
        }

        using FileStream stream = new(path, options);
    }

    /// <summary>Writes a new text file readable only by its owner; refuses to overwrite an existing file.</summary>
    /// <param name="path">The file.</param>
    /// <param name="contents">The text.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    /// <exception cref="IOException">The file already exists.</exception>
    public static async Task WriteNewTextAsync(string path, string contents, CancellationToken cancellationToken)
    {
        FileStreamOptions options = new() { Mode = System.IO.FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = FileMode;
        }

        FileStream stream = new(path, options);
        await using (stream.ConfigureAwait(false))
        {
            StreamWriter writer = new(stream);
            await using (writer.ConfigureAwait(false))
            {
                await writer.WriteAsync(contents.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
