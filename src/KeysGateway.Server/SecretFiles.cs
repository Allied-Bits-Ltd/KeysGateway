using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using KeysGateway.Server.Translations;
using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Server;

/// <summary>
/// Reads and writes secrets (the token pepper) kept in a file, and reads TLS certificate, private key and CA files. An
/// installer protects the directory of the file; the messages name the file, never its content.
/// </summary>
internal static class SecretFiles
{
    /// <summary>The largest secret or private key file read (64 KiB); a pepper is a few dozen bytes, a key a few KiB.</summary>
    public const int MaxSecretFileBytes = 64 * 1024;

    /// <summary>The largest certificate or CA file read (1 MiB); a large CA bundle is a few hundred KiB.</summary>
    public const int MaxCertificateFileBytes = 1024 * 1024;

    private const UnixFileMode GroupOrOthers = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;

    private static readonly char[] Whitespace = [' ', '\t', '\r', '\n'];

    private enum ReadFailure
    {
        None,
        Empty,
        NotRegular,
        TooLarge,
    }

    /// <summary>Reads a secret from a file: the UTF-8 byte order mark and trailing whitespace (including CR and LF) are dropped.</summary>
    /// <param name="path">The file.</param>
    /// <param name="error">The problem (naming the file, never its content), or <see langword="null"/>.</param>
    /// <returns>The secret, or <see langword="null"/> if the file cannot be read or is empty.</returns>
    public static string? ReadSecret(string path, out string? error) => ReadSecret(path, out error, out _);

    /// <summary>
    /// Reads a secret file (a pepper): at most <see cref="MaxSecretFileBytes"/> bytes, so that a mistyped path to a device
    /// or a large file fails clearly.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="error">The problem, or <see langword="null"/>.</param>
    /// <param name="warning">On Linux and macOS, a warning when the file is readable or writable by its group or by others; otherwise <see langword="null"/>.</param>
    /// <returns>The secret, trimmed, or <see langword="null"/>.</returns>
    public static string? ReadSecret(string path, out string? error, out string? warning)
    {
        warning = null;
        string text;
        try
        {
            switch (ReadBounded(path, MaxSecretFileBytes, out byte[] buffer, out int total, out uint? owner))
            {
                case ReadFailure.TooLarge:
                    error = ServerMessages.SecretFileTooLarge.Filled(path, MaxSecretFileBytes);
                    return null;
                case ReadFailure.Empty:
                    error = ServerMessages.SecretFileEmpty.Filled(path);
                    return null;
                case ReadFailure.NotRegular:
                    error = ServerMessages.ConfigFileNotRegular.Filled(path);
                    return null;
                default:
                    break;
            }

            try
            {
                text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(buffer, 0, total);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }

            warning = Join(IsReadableByOthers(path) ? ServerMessages.SecretFileReadableByOthers.Filled(path) : null, OwnerWarning(path, owner));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or DecoderFallbackException)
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
    /// Checks a file that holds a private key (the Azure <c>ClientCertificate</c> credential) as <see cref="ReadSecret(string, out string?, out string?)"/>
    /// checks a pepper file, with the file type checks of <see cref="LoadCertificateWithKey"/>: a regular file (a
    /// directory, a device or a pipe is refused before anything is read), not empty, at most
    /// <see cref="MaxCertificateFileBytes"/> bytes, and on Linux and macOS not readable or writable by its group or by
    /// others. The content is read only to measure it and is cleared at once.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="error">The problem (naming the file, never its content), or <see langword="null"/>.</param>
    /// <param name="exposed">Receives <see langword="true"/> when the group or others may read or change the file.</param>
    /// <returns><see langword="true"/> if the file passes; the exposure is a warning, not an error.</returns>
    public static bool CheckPrivateFile(string path, out string? error, out bool exposed) => CheckPrivateFile(path, out error, out exposed, out _);

    /// <summary>
    /// Checks a file that holds a private key as <see cref="CheckPrivateFile(string, out string?, out bool)"/> does, and
    /// on Linux its owner.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="error">The problem (naming the file, never its content), or <see langword="null"/>.</param>
    /// <param name="exposed">Receives <see langword="true"/> when the group or others may read or change the file.</param>
    /// <param name="ownerWarning">On Linux, a warning when another user than the gateway's account or root owns the file; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if the file passes; the exposure and the owner are warnings, not errors.</returns>
    public static bool CheckPrivateFile(string path, out string? error, out bool exposed, out string? ownerWarning)
    {
        exposed = false;
        ownerWarning = null;
        ReadFailure failure;
        try
        {
            failure = ReadBounded(path, MaxCertificateFileBytes, out byte[] buffer, out _, out uint? owner);
            CryptographicOperations.ZeroMemory(buffer);
            exposed = failure == ReadFailure.None && IsReadableByOthers(path);
            ownerWarning = failure == ReadFailure.None ? OwnerWarning(path, owner) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = ServerMessages.SecretFileUnreadable.Filled(path, ex.GetType().Name);
            return false;
        }

        error = failure switch
        {
            ReadFailure.TooLarge => ServerMessages.ConfigFileTooLarge.Filled(path, MaxCertificateFileBytes),
            ReadFailure.Empty or ReadFailure.NotRegular => ServerMessages.ConfigFileNotRegular.Filled(path),
            _ => null,
        };
        return error is null;
    }

    /// <summary>
    /// Loads a TLS certificate and its private key from PEM files, with the checks of a secret file: a path that
    /// names a directory, a device, a pipe or an empty file is refused, files are read up to a size limit, and on Linux
    /// and macOS a key file that its group or other users can read or change gives a warning. The key is round-tripped
    /// through PKCS#12 so that SChannel can use it on Windows.
    /// </summary>
    /// <param name="certificatePath">The certificate (and chain) PEM file.</param>
    /// <param name="keyPath">The private key PEM file.</param>
    /// <param name="error">The problem (naming the file, never its content), or <see langword="null"/>.</param>
    /// <param name="warning">The file mode warning, or <see langword="null"/>.</param>
    /// <returns>The certificate with its private key, or <see langword="null"/> on an error.</returns>
    public static X509Certificate2? LoadCertificateWithKey(string certificatePath, string keyPath, out string? error, out string? warning)
    {
        warning = null;
        char[]? certificateText = null;
        char[]? keyText = null;
        try
        {
            certificateText = ReadPemText(certificatePath, MaxCertificateFileBytes, out error, out _);
            if (certificateText is null)
            {
                return null;
            }

            keyText = ReadPemText(keyPath, MaxSecretFileBytes, out error, out uint? keyOwner);
            if (keyText is null)
            {
                return null;
            }

            warning = Join(IsReadableByOthers(keyPath) ? ServerMessages.PrivateKeyFileReadableByOthers.Filled(keyPath) : null, OwnerWarning(keyPath, keyOwner));

            using X509Certificate2 pem = X509Certificate2.CreateFromPem(certificateText, keyText);
            byte[] pfx = pem.Export(X509ContentType.Pkcs12, string.Empty);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pfx, string.Empty);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // CreateFromPem reports a missing or mismatched key as CryptographicException or ArgumentException; neither
            // message quotes the file content.
            error = ex.Message;
            return null;
        }
        finally
        {
            ZeroChars(certificateText);
            ZeroChars(keyText);
        }
    }

    /// <summary>
    /// Adds the certificates of a PEM file (trusted CAs) to a collection, with the size and file type checks of
    /// <see cref="LoadCertificateWithKey"/>.
    /// </summary>
    /// <param name="path">The PEM file.</param>
    /// <param name="into">Receives the certificates.</param>
    /// <param name="error">The problem, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if the file was read; it may hold no certificate.</returns>
    public static bool TryImportCertificates(string path, X509Certificate2Collection into, out string? error)
    {
        char[]? text = null;
        try
        {
            text = ReadPemText(path, MaxCertificateFileBytes, out error, out _);
            if (text is null)
            {
                return false;
            }

            into.ImportFromPem(text);
            return true;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = ex.Message;
            return false;
        }
        finally
        {
            ZeroChars(text);
        }
    }

    // Reads a PEM file as text, or returns null with the problem.
    private static char[]? ReadPemText(string path, int max, out string? error, out uint? owner)
    {
        switch (ReadBounded(path, max, out byte[] buffer, out int total, out owner))
        {
            case ReadFailure.TooLarge:
                error = ServerMessages.ConfigFileTooLarge.Filled(path, max);
                return null;
            case ReadFailure.Empty:
            case ReadFailure.NotRegular:
                error = ServerMessages.ConfigFileNotRegular.Filled(path);
                return null;
            default:
                break;
        }

        try
        {
            // PEM is ASCII; Latin-1 maps every byte to one character, so nothing fails to decode.
            char[] text = new char[total];
            Encoding.Latin1.GetChars(buffer, 0, total, text, 0);
            error = null;
            return text;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static void ZeroChars(char[]? text)
    {
        if (text is not null)
        {
            Array.Clear(text);
        }
    }

    private static bool IsReadableByOthers(string path)
        => !OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & GroupOrOthers) != UnixFileMode.None;

    /// <summary>
    /// The warning for a secret or private key file that another user than the gateway's account or root owns: the owner
    /// can change its mode and replace its content.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="owner">The owner of the file that was read, or <see langword="null"/> if unknown.</param>
    /// <returns>The warning, or <see langword="null"/>.</returns>
    internal static string? OwnerWarning(string path, uint? owner)
    {
        uint? current = UnixFileOwner.CurrentUser();
        return UnixFileOwner.IsForeign(owner, current) ? ServerMessages.SecretFileForeignOwner.Filled(path, owner!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture), current!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)) : null;
    }

    private static string? Join(string? first, string? second)
        => first is null ? second : second is null ? first : first + " " + second;

    // Reads at most max bytes. A directory, a file of length 0 and a stream that cannot seek are refused before anything
    // is read: a mistyped path to a pipe would otherwise block the start-up, and one to a device would read without end.
    // A pipe or character device reports length 0, so on Linux and macOS "Empty" also covers them.
    private static ReadFailure ReadBounded(string path, int max, out byte[] buffer, out int total, out uint? owner)
    {
        buffer = [];
        total = 0;
        owner = null;
        if (Directory.Exists(path))
        {
            return ReadFailure.NotRegular;
        }

        FileInfo info = new(path);
        if (info.Exists && info.Length == 0)
        {
            return ReadFailure.Empty;
        }

        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!stream.CanSeek)
        {
            return ReadFailure.NotRegular;
        }

        owner = UnixFileOwner.Of(stream.SafeFileHandle); // of the file read, not of what the path names later

        if (stream.Length > max)
        {
            return ReadFailure.TooLarge;
        }

        buffer = new byte[max + 1];
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
        {
            total += read;
        }

        if (total > max)
        {
            CryptographicOperations.ZeroMemory(buffer);
            buffer = [];
            total = 0;
            return ReadFailure.TooLarge;
        }

        return ReadFailure.None;
    }

    /// <summary>
    /// Creates a new file holding <paramref name="content"/>. Missing parent directories are created for the owner only on
    /// Linux and macOS; the file is created with mode 0600 and never overwrites anything. On Windows the file inherits the
    /// ACL of its directory.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="content">The text.</param>
    /// <exception cref="SecretFileExistsException">Something already exists at the path.</exception>
    /// <exception cref="IOException">The file could not be written; no partial file is left.</exception>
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

        FileStream stream;
        try
        {
            stream = new(path, options);
        }
        catch (IOException ex) when (File.Exists(path) || Directory.Exists(path))
        {
            throw new SecretFileExistsException(path, ex);
        }

        bool written = false;
        try
        {
            using (stream)
            {
                stream.Write(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content));
            }

            written = true;
        }
        finally
        {
            if (!written)
            {
                // Do not leave a partial secret behind.
                File.Delete(path);
            }
        }
    }
}
