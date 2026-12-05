using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Logging;

/// <summary>Adds the rolling log file from configuration.</summary>
internal static class FileLogging
{
    /// <summary>Adds the log file provider if <c>Logging:File:Path</c> is set and the settings are valid.</summary>
    /// <param name="logging">The logging builder.</param>
    /// <param name="configuration">The configuration root.</param>
    /// <param name="contentRoot">The directory a relative path is resolved against.</param>
    /// <param name="errorOutput">Where write failures are reported (standard error).</param>
    /// <returns>The configuration problems; when there are any, nothing is added.</returns>
    public static IReadOnlyList<string> AddFileLog(this ILoggingBuilder logging, IConfiguration configuration, string contentRoot, TextWriter errorOutput)
    {
        FileLogOptions options = new();
        List<string> errors = [];
        if (!LoggingBinding.TryBind(configuration, FileLogOptions.SectionName, options, errors))
        {
            return errors;
        }

        if (string.IsNullOrWhiteSpace(options.Path))
        {
            return [];
        }

#pragma warning disable CA2000 // the service container disposes the provider
        FileLoggerProvider? provider = Create(options, contentRoot, errorOutput.WriteLine, TimeProvider.System, errors);
#pragma warning restore CA2000
        if (provider is not null)
        {
            // Registered through factories: the container disposes what a factory returns (writing the queued messages at
            // shutdown), but never an instance registered as it is. Dispose may run twice; it is idempotent.
            logging.Services.AddSingleton(_ => provider);
            logging.Services.AddSingleton<ILoggerProvider>(sp => sp.GetRequiredService<FileLoggerProvider>());
        }

        return errors;
    }

    /// <summary>
    /// Once the host is built, also reports log file failures through the other log outputs (event 5305): a Windows
    /// service has no standard error.
    /// </summary>
    /// <param name="services">The host's services.</param>
    public static void ReportFileLogFailuresThroughLog(this IServiceProvider services)
    {
        if (services.GetService<FileLoggerProvider>() is { } provider)
        {
            provider.ReportThrough(services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(FileLoggerProvider).FullName!));
        }
    }

    /// <summary>Validates the settings and creates the provider.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="contentRoot">The directory a relative path is resolved against.</param>
    /// <param name="report">Writes a line about write failures.</param>
    /// <param name="time">The clock.</param>
    /// <param name="errors">Receives the problems.</param>
    /// <returns>The provider, or <see langword="null"/> if the settings are invalid.</returns>
    internal static FileLoggerProvider? Create(FileLogOptions options, string contentRoot, Action<string> report, TimeProvider time, List<string> errors)
    {
        int before = errors.Count;
        string? path = Validate(options, contentRoot, errors);
        return errors.Count == before ? new FileLoggerProvider(path!, options, report, time) : null;
    }

    /// <summary>
    /// Checks <c>Logging:File</c> as the server does at start-up, without creating the file or its folder (used by
    /// <c>config validate</c>).
    /// </summary>
    /// <param name="configuration">The configuration root.</param>
    /// <param name="contentRoot">The directory a relative path is resolved against.</param>
    /// <returns>The configuration problems.</returns>
    internal static IReadOnlyList<string> Check(IConfiguration configuration, string contentRoot)
    {
        FileLogOptions options = new();
        List<string> errors = [];
        if (LoggingBinding.TryBind(configuration, FileLogOptions.SectionName, options, errors) && !string.IsNullOrWhiteSpace(options.Path))
        {
            Validate(options, contentRoot, errors);
        }

        return errors;
    }

    private static string? Validate(FileLogOptions options, string contentRoot, List<string> errors)
    {
        const string Where = FileLogOptions.SectionName;
        string configured = options.Path ?? string.Empty;
        string? path = null;
        try
        {
            path = Path.GetFullPath(configured, contentRoot);
            if (Directory.Exists(path) || path.EndsWith(Path.DirectorySeparatorChar) || path.EndsWith(Path.AltDirectorySeparatorChar))
            {
                errors.Add(ServerMessages.ConfigFileLogPathInvalid.Filled(Where + ":" + nameof(options.Path), configured, ServerMessages.FileLogPathIsDirectory.CurrentValue));
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            errors.Add(ServerMessages.ConfigFileLogPathInvalid.Filled(Where + ":" + nameof(options.Path), configured, ex.Message));
        }

        if (options.RollSizeBytes < FileLogOptions.MinRollSize)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(options.RollSizeBytes), FileLogOptions.MinRollSize, int.MaxValue, options.RollSizeBytes));
        }

        if (options.RetainedFiles is < 0 or > FileLogOptions.MaxRetainedFiles)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(options.RetainedFiles), 0, FileLogOptions.MaxRetainedFiles, options.RetainedFiles));
        }

        if (!string.Equals(options.FormatterName, FileLogOptions.TextFormat, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(options.FormatterName, FileLogOptions.JsonFormat, StringComparison.OrdinalIgnoreCase))
        {
            errors.Add(ServerMessages.ConfigUnknownValue.Filled(Where, nameof(options.FormatterName), options.FormatterName, FileLogOptions.TextFormat + ", " + FileLogOptions.JsonFormat));
        }

        if (options.QueueCapacity is < 1 or > 1_000_000)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(options.QueueCapacity), 1, 1_000_000, options.QueueCapacity));
        }

        return path;
    }
}
