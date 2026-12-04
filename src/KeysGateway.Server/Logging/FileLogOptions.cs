namespace KeysGateway.Server.Logging;

/// <summary>
/// Settings of the rolling log file, bound from <c>Logging:File</c>. The file is written only when <see cref="Path"/>
/// is set. The level and category filters are the standard ones under <c>Logging:File:LogLevel</c>.
/// </summary>
internal sealed class FileLogOptions
{
    /// <summary>The configuration section.</summary>
    public const string SectionName = "Logging:File"; // fixed text: configuration path

    /// <summary>The plain-text format.</summary>
    public const string TextFormat = "text"; // fixed text: configuration value

    /// <summary>The JSON-lines format.</summary>
    public const string JsonFormat = "json"; // fixed text: configuration value

    /// <summary>The smallest <see cref="RollSizeBytes"/>.</summary>
    public const int MinRollSize = 64 * 1024;

    /// <summary>The largest <see cref="RetainedFiles"/>.</summary>
    public const int MaxRetainedFiles = 1000;

    /// <summary>
    /// Gets or sets the path of the log file. A relative path is resolved against the content root (the directory of
    /// the configuration files). Empty (the default) means no log file.
    /// </summary>
    public string? Path { get; set; }

    /// <summary>Gets or sets the size at which the file is rolled over, in bytes. The default is 10 MiB.</summary>
    public int RollSizeBytes { get; set; } = 10 * 1024 * 1024;

    /// <summary>
    /// Gets or sets how many rolled-over files are kept (<c>name.1.log</c> is the newest). The default is 10; 0 keeps
    /// none.
    /// </summary>
    public int RetainedFiles { get; set; } = 10;

    /// <summary>Gets or sets the format: <c>text</c> (default) or <c>json</c> (one JSON object per line).</summary>
    public string FormatterName { get; set; } = TextFormat;

    /// <summary>Gets or sets how many messages may wait to be written; when full, the oldest are dropped and counted.</summary>
    public int QueueCapacity { get; set; } = 10_000;
}
