using System.Text;

using KeysGateway.Server.Translations;
using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Server;

/// <summary>
/// Reads and writes secrets (the token pepper) kept in a file. An installer protects the directory of the file; the
/// messages name the file, never its content.
/// </summary>
internal static class SecretFiles
{
    private static readonly char[] Whitespace = [' ', '\t', '\r', '\n'];

    /// <summary>Reads a secret from a file: the UTF-8 byte order mark and trailing whitespace (including CR and LF) are dropped.</summary>
    /// <param name="path">The file.</param>
    /// <param name="error">The problem (naming the file, never its content), or <see langword="null"/>.</param>
    /// <returns>The secret, or <see langword="null"/> if the file cannot be read or is empty.</returns>
    public static string? ReadSecret(string path, out string? error)
    {
        string text;
        try
        {
            text = File.ReadAllText(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = ServerMessages.SecretFileUnreadable.Filled(path, ex.GetType().Name);
            return null;
        }

        string secret = text.TrimStart('\uFEFF').Trim(Whitespace);
        if (secret.Length == 0)
        {
            error = ServerMessages.SecretFileEmpty.Filled(path);
            return null;
        }

        error = null;
        return secret;
    }

    /// <summary>
    /// Creates a new file holding <paramref name="content"/>. Missing parent directories are created for the owner only on
    /// Linux and macOS; the file is created with mode 0600 and never overwrites anything. On Windows the file inherits the
    /// ACL of its directory.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="content">The text.</param>
    /// <exception cref="IOException">Something already exists at the path.</exception>
    public static void WriteNew(string path, string content)
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            OwnerOnlyFiles.CreateDirectory(directory);
        }

        FileStreamOptions options = new() { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using FileStream stream = new(path, options);
        stream.Write(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content));
    }
}
