namespace KeysGateway.Licensing;

/// <summary>The outcome of trying to read a licence key file.</summary>
public enum LicenseFileStatus
{
    /// <summary>The file was read and holds text.</summary>
    Read,

    /// <summary>The file does not exist.</summary>
    Missing,

    /// <summary>The file exists but could not be read.</summary>
    Unreadable,

    /// <summary>The file has no content or only white space.</summary>
    Empty,

    /// <summary>The text is longer than a licence key can be.</summary>
    TooLarge,
}
