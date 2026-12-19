namespace KeysGateway.Licensing;

/// <summary>
/// What was found when reading a licence key file.
/// </summary>
/// <param name="Status">The outcome.</param>
/// <param name="Source">The path of the file, or <c>-</c> for standard input.</param>
/// <param name="Text">The decoded text (line breaks kept) when <paramref name="Status"/> is <see cref="LicenseFileStatus.Read"/>; otherwise <see langword="null"/>.</param>
/// <param name="ErrorType">The type name of the exception when the file is unreadable; never its message.</param>
/// <param name="Length">The number of bytes read, or the file length.</param>
public sealed record LicenseKeyFileContent(LicenseFileStatus Status, string Source, string? Text, string? ErrorType, long Length);
