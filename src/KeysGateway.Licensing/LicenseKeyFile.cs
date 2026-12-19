using System.Diagnostics.CodeAnalysis;
using System.Security;
using System.Text;
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>
/// Locates and reads the licence key file. The text of a key is never put into exceptions or logs here.
/// </summary>
public static class LicenseKeyFile
{
    /// <summary>The name of the key file in the content root when no path is configured.</summary>
    public const string DefaultFileName = "license.key";

    /// <summary>The configuration setting that names the key file.</summary>
    public const string KeyFileSetting = "KeysGateway:License:KeyFile"; // fixed text: the configuration path of the setting

    // The largest legal text is MaxTextLength characters; a character takes at most 4 bytes in UTF-8 and UTF-16 pairs, plus a 4-byte BOM.
    private const long ByteCap = (4L * LicenseKeyText.MaxTextLength) + 4;

    /// <summary>Resolves the key file path; a relative setting is resolved against the content root.</summary>
    /// <param name="contentRoot">The application's content root.</param>
    /// <param name="configured">The configured path, or <see langword="null"/> for the default file name.</param>
    /// <returns>The full path.</returns>
    /// <exception cref="ArgumentException">The setting is not a valid path, for example it contains a null character.</exception>
    /// <exception cref="NotSupportedException">The setting is not a valid path on this platform.</exception>
    /// <exception cref="PathTooLongException">The path is too long.</exception>
    public static string ResolvePath(string contentRoot, string? configured)
    {
        ArgumentNullException.ThrowIfNull(contentRoot);
        return Path.GetFullPath(string.IsNullOrWhiteSpace(configured) ? DefaultFileName : configured, contentRoot);
    }

    /// <summary>Resolves the key file path like <see cref="ResolvePath"/>, without throwing for an invalid setting.</summary>
    /// <param name="contentRoot">The application's content root.</param>
    /// <param name="configured">The configured path, or <see langword="null"/> for the default file name.</param>
    /// <param name="path">The full path, or <see langword="null"/> when the setting is not a valid path.</param>
    /// <param name="errorType">The type name of the exception when the setting is not a valid path; never its message.</param>
    /// <returns><see langword="true"/> when the path could be resolved.</returns>
    public static bool TryResolvePath(string contentRoot, string? configured, [NotNullWhen(true)] out string? path, [NotNullWhen(false)] out string? errorType)
    {
        ArgumentNullException.ThrowIfNull(contentRoot);
        try
        {
            path = ResolvePath(contentRoot, configured);
            errorType = null;
            return true;
        }
        catch (Exception ex) when (IsPathError(ex))
        {
            path = null;
            errorType = ex.GetType().Name;
            return false;
        }
    }

    /// <summary>Resolves the configured key file path and reads the file. An invalid setting is reported as unreadable.</summary>
    /// <param name="contentRoot">The application's content root.</param>
    /// <param name="configured">The configured path, or <see langword="null"/> for the default file name.</param>
    /// <returns>The content or the reason there is none. The source is the full path, or the setting (control characters
    /// replaced by <c>?</c>) when it is not a valid path.</returns>
    public static LicenseKeyFileContent ReadConfigured(string contentRoot, string? configured)
    {
        ArgumentNullException.ThrowIfNull(contentRoot);
        return TryResolvePath(contentRoot, configured, out string? path, out string? errorType)
            ? Read(path)
            : new LicenseKeyFileContent(LicenseFileStatus.Unreadable, Printable(configured!), null, errorType, 0);
    }

    /// <summary>Reads the key file at <paramref name="path"/>.</summary>
    /// <param name="path">The full path.</param>
    /// <returns>The content or the reason there is none.</returns>
    public static LicenseKeyFileContent Read(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return Read(stream, path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new LicenseKeyFileContent(LicenseFileStatus.Missing, path, null, null, 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException || IsPathError(ex))
        {
            return Unreadable(path, ex);
        }
    }

    /// <summary>Reads key text from a stream, such as standard input.</summary>
    /// <param name="stream">The stream to read.</param>
    /// <param name="source">What to report as the source (<c>-</c> for standard input).</param>
    /// <returns>The content or the reason there is none.</returns>
    public static LicenseKeyFileContent Read(Stream stream, string source)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(source);
        try
        {
            long declared = stream.CanSeek ? stream.Length : -1;
            if (declared > ByteCap)
            {
                return new LicenseKeyFileContent(LicenseFileStatus.TooLarge, source, null, null, declared);
            }

            byte[] buffer = new byte[ByteCap + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int n = stream.Read(buffer, total, buffer.Length - total);
                if (n == 0)
                {
                    break;
                }

                total += n;
            }

            if (total > ByteCap)
            {
                return new LicenseKeyFileContent(LicenseFileStatus.TooLarge, source, null, null, total);
            }

            string text = Decode(buffer, total);
            if (string.IsNullOrWhiteSpace(text))
            {
                return new LicenseKeyFileContent(LicenseFileStatus.Empty, source, null, null, total);
            }

            return text.Length > LicenseKeyText.MaxTextLength
                ? new LicenseKeyFileContent(LicenseFileStatus.TooLarge, source, null, null, total)
                : new LicenseKeyFileContent(LicenseFileStatus.Read, source, text, null, total);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            return Unreadable(source, ex);
        }
    }

    private static string Decode(byte[] buffer, int length)
    {
        using var memory = new MemoryStream(buffer, 0, length, writable: false);
        using var reader = new StreamReader(memory, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd(); // the reader consumes one byte order mark, if there is one
    }

    // What Path and FileStream throw for a string that is not a valid path.
    private static bool IsPathError(Exception ex) => ex is ArgumentException or NotSupportedException or PathTooLongException;

    private static string Printable(string text) => string.Concat(text.Select(c => char.IsControl(c) ? '?' : c));

    private static LicenseKeyFileContent Unreadable(string source, Exception ex) =>
        new(LicenseFileStatus.Unreadable, source, null, ex.GetType().Name, 0);
}
