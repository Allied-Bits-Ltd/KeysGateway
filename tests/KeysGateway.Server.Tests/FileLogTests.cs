using System.Text;
using System.Text.Json;

using KeysGateway.Server.Logging;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace KeysGateway.Server.Tests;

/// <summary>The rolling log file (Logging:File) and the Event Log source (Logging:EventLog:SourceName).</summary>
public sealed class FileLogTests : IDisposable
{
    private static readonly Action<ILogger, int, string, Exception?> NumberedLine =
        LoggerMessage.Define<int, string>(LogLevel.Information, new EventId(7), "{Index} {Text}");

    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-filelog-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> reported = [];

    public FileLogTests() => Directory.CreateDirectory(dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best effort
        }
    }

    [Fact]
    public void Text_lines_carry_time_level_category_and_event_and_indent_further_lines()
    {
        string path = Path.Combine(dir, "gw.log");
        using (FileLoggerProvider provider = Create(new FileLogOptions { Path = path }))
        {
            ILogger audit = provider.CreateLogger("KeysGateway.Audit");
            audit.Log(LogLevel.Information, new EventId(9001, "Audit"), "audit protocol=vault outcome=success");
            audit.Log(LogLevel.Warning, new EventId(17), "first line\n2026-01-01T00:00:00.000Z crit Forged[1] not an event");
            audit.Log(LogLevel.Error, new EventId(18), new InvalidOperationException("broken"), "with exception");
        }

        string[] lines = File.ReadAllLines(path);
        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z info KeysGateway\.Audit\[9001\] audit protocol=vault outcome=success$", lines[0]);
        Assert.EndsWith(" warn KeysGateway.Audit[17] first line", lines[1], StringComparison.Ordinal);
        Assert.Equal("    2026-01-01T00:00:00.000Z crit Forged[1] not an event", lines[2]); // cannot pass for an event
        Assert.EndsWith(" fail KeysGateway.Audit[18] with exception", lines[3], StringComparison.Ordinal);
        Assert.StartsWith("    System.InvalidOperationException: broken", lines[4], StringComparison.Ordinal);
        Assert.Equal(5, lines.Length);
    }

    [Fact]
    public void Json_lines_are_one_object_each()
    {
        string path = Path.Combine(dir, "gw.json.log");
        using (FileLoggerProvider provider = Create(new FileLogOptions { Path = path, FormatterName = "JSON" }))
        {
            ILogger logger = provider.CreateLogger("KeysGateway.Test");
            logger.Log(LogLevel.Debug, new EventId(1234, "LogSomething"), "line one\nline \"two\"");
            logger.Log(LogLevel.Error, new EventId(5), new InvalidOperationException("broken"), "failed");
        }

        string[] lines = File.ReadAllLines(path);
        Assert.Equal(2, lines.Length);
        using JsonDocument first = JsonDocument.Parse(lines[0]);
        Assert.Equal("Debug", first.RootElement.GetProperty("level").GetString());
        Assert.Equal("KeysGateway.Test", first.RootElement.GetProperty("category").GetString());
        Assert.Equal(1234, first.RootElement.GetProperty("eventId").GetInt32());
        Assert.Equal("LogSomething", first.RootElement.GetProperty("eventName").GetString());
        Assert.Equal("line one\nline \"two\"", first.RootElement.GetProperty("message").GetString());
        Assert.EndsWith("Z", first.RootElement.GetProperty("time").GetString(), StringComparison.Ordinal);
        Assert.False(first.RootElement.TryGetProperty("exception", out _));
        using JsonDocument second = JsonDocument.Parse(lines[1]);
        Assert.StartsWith("System.InvalidOperationException: broken", second.RootElement.GetProperty("exception").GetString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(0)]
    public void The_file_rolls_over_at_the_size_limit_and_keeps_the_configured_number_of_old_files(int retained)
    {
        string path = Path.Combine(dir, "roll.log");
        string text = new('x', 1000);
        using (FileLoggerProvider provider = Create(new FileLogOptions { Path = path, RollSizeBytes = FileLogOptions.MinRollSize, RetainedFiles = retained }))
        {
            ILogger logger = provider.CreateLogger("KeysGateway.Test");
            for (int i = 0; i < 300; i++) // about 4.5 files' worth
            {
                NumberedLine(logger, i, text, null);
            }
        }

        string[] files = [.. Directory.GetFiles(dir).Select(Path.GetFileName).Order(StringComparer.Ordinal)!];
        string[] expected = retained == 2 ? ["roll.1.log", "roll.2.log", "roll.log"] : ["roll.log"];
        Assert.Equal(expected, files);
        foreach (string file in files)
        {
            Assert.True(new FileInfo(Path.Combine(dir, file)).Length <= FileLogOptions.MinRollSize, file);
        }

        // The newest messages are in the current file, the ones before them in roll.1.log.
        Assert.Contains("] 299 x", File.ReadAllText(path), StringComparison.Ordinal);
        if (retained == 2)
        {
            int lastInFirst = File.ReadAllLines(Path.Combine(dir, "roll.1.log")).Length;
            Assert.True(lastInFirst > 0);
            Assert.DoesNotContain("] 299 x", File.ReadAllText(Path.Combine(dir, "roll.1.log")), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_relative_path_is_resolved_against_the_content_root_and_the_directory_is_created_owner_only()
    {
        List<string> errors = [];
        using (FileLoggerProvider provider = FileLogging.Create(new FileLogOptions { Path = Path.Combine("logs", "gw.log") }, dir, reported.Add, TimeProvider.System, errors)!)
        {
            Assert.Empty(errors);
            Assert.Equal(Path.Combine(dir, "logs", "gw.log"), provider.FilePath);
            provider.CreateLogger("KeysGateway.Test").Log(LogLevel.Information, new EventId(1), "hello");
        }

        string file = Path.Combine(dir, "logs", "gw.log");
        Assert.Contains("hello", File.ReadAllText(file), StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.Combine(dir, "logs")));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
        }
    }

    [Fact]
    public void An_existing_file_is_appended_to_and_restricted_to_its_owner()
    {
        string path = Path.Combine(dir, "existing.log");
        File.WriteAllText(path, "earlier\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }

        using (FileLoggerProvider provider = Create(new FileLogOptions { Path = path }))
        {
            provider.CreateLogger("KeysGateway.Test").Log(LogLevel.Information, new EventId(1), "later");
        }

        string[] lines = File.ReadAllLines(path);
        Assert.Equal("earlier", lines[0]);
        Assert.EndsWith("later", lines[1], StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public async Task A_failed_write_is_reported_once_and_writing_resumes_with_the_count_of_lost_messages()
    {
        string blocker = Path.Combine(dir, "blocked");
        await File.WriteAllTextAsync(blocker, "a file where the log directory should be", TestContext.Current.CancellationToken);
        string path = Path.Combine(blocker, "gw.log");
        ManualClock clock = new();
        using CollectingLoggerFactory diagnostics = new();
        using (FileLoggerProvider provider = CreateWith(new FileLogOptions { Path = path }, clock))
        {
            provider.ReportThrough(diagnostics.CreateLogger("diagnostics"));
            ILogger logger = provider.CreateLogger("KeysGateway.Test");
            logger.Log(LogLevel.Information, new EventId(1), "lost one");
            logger.Log(LogLevel.Information, new EventId(2), "lost two");
            await WaitUntilAsync(() => reported.Count > 0);

            File.Delete(blocker);
            logger.Log(LogLevel.Information, new EventId(3), "lost three"); // before the retry interval
            await Task.Delay(200, TestContext.Current.CancellationToken);
            clock.Advance(TimeSpan.FromSeconds(6));
            logger.Log(LogLevel.Information, new EventId(4), "written");
            await WaitUntilAsync(() => reported.Count > 1);
        }

        Assert.Equal(2, reported.Count);
        Assert.Contains("cannot write", reported[0], StringComparison.Ordinal);
        Assert.Contains("writing again", reported[1], StringComparison.Ordinal);
        Assert.Contains(diagnostics.Entries, e => e.EventId == 5305 && e.Level == LogLevel.Warning && e.Message.Contains(path, StringComparison.Ordinal));
        Assert.Contains(diagnostics.Entries, e => e.EventId == 5306 && e.Level == LogLevel.Information);
        string[] lines = await File.ReadAllLinesAsync(path, TestContext.Current.CancellationToken);
        Assert.Contains("3 log messages were not written to this file", lines[0], StringComparison.Ordinal);
        Assert.EndsWith("written", lines[1], StringComparison.Ordinal);
        Assert.Equal(2, lines.Length);
    }

    [Fact]
    public void Invalid_settings_are_configuration_errors()
    {
        List<string> errors = [];
        using FileLoggerProvider? provider = FileLogging.Create(
            new FileLogOptions { Path = dir, RollSizeBytes = 1000, RetainedFiles = -1, FormatterName = "xml", QueueCapacity = 0 }, dir, reported.Add, TimeProvider.System, errors);

        Assert.Null(provider);
        Assert.Contains(errors, e => e.Contains("Logging:File:Path", StringComparison.Ordinal) && e.Contains("directory", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Logging:File:RollSizeBytes", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Logging:File:RetainedFiles", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("FormatterName", StringComparison.Ordinal) && e.Contains("xml", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Logging:File:QueueCapacity", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Queued_messages_are_written_and_the_file_closed_when_the_host_stops()
    {
        const int Count = 50_000;
        string path = Path.Combine(dir, "shutdown.log");
        IConfiguration config = Config(new() { ["Logging:File:Path"] = "shutdown.log", ["Logging:File:QueueCapacity"] = "100000" });

        // Registered through AddFileLog, as the server does: the container owns the provider.
        ServiceCollection services = new();
        services.AddLogging(b =>
        {
            b.SetMinimumLevel(LogLevel.Trace);
            Assert.Empty(b.AddFileLog(config, dir, TextWriter.Null));
        });
        ServiceProvider container = services.BuildServiceProvider();
        ILogger logger = container.GetRequiredService<ILoggerFactory>().CreateLogger("KeysGateway.Test");
        for (int i = 0; i < Count; i++)
        {
            NumberedLine(logger, i, "queued", null);
        }

        // Stopping the host disposes the provider: it writes what is queued (waiting up to 3 s), then closes the file.
        // A provider the container does not dispose would leave messages queued and the file open.
        await container.DisposeAsync();

        if (OperatingSystem.IsWindows())
        {
            using FileStream exclusive = new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); // fails while the file is open
        }

        string[] lines = await File.ReadAllLinesAsync(path, TestContext.Current.CancellationToken);
        Assert.Equal(Count, lines.Length);
        Assert.EndsWith("] " + (Count - 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + " queued", lines[^1], StringComparison.Ordinal);
    }

    [Fact]
    public void Without_a_path_there_is_no_log_file_and_the_level_filters_come_from_Logging_File_LogLevel()
    {
        ServiceCollection none = new();
        Assert.DoesNotContain(none.AddLogging(b => Assert.Empty(b.AddFileLog(Config([]), dir, TextWriter.Null))), s => s.ServiceType == typeof(FileLoggerProvider));

        string path = Path.Combine(dir, "filtered.log");
        IConfiguration config = Config(new()
        {
            ["Logging:File:Path"] = "filtered.log",
            ["Logging:File:LogLevel:Default"] = "Warning",
            ["Logging:File:LogLevel:KeysGateway.Audit"] = "Information",
        });
        ServiceCollection services = new();
        services.AddLogging(b =>
        {
            b.AddConfiguration(config.GetSection("Logging"));
            Assert.Empty(b.AddFileLog(config, dir, TextWriter.Null));
        });
        using (ServiceProvider sp = services.BuildServiceProvider())
        {
            ILoggerFactory factory = sp.GetRequiredService<ILoggerFactory>();
            factory.CreateLogger("KeysGateway.Audit").LogInformation(new EventId(9001), "audited");
            factory.CreateLogger("KeysGateway.Core").LogInformation(new EventId(1), "filtered out");
            factory.CreateLogger("KeysGateway.Core").LogWarning(new EventId(2), "kept");
        }

        string text = File.ReadAllText(path);
        Assert.Contains("audited", text, StringComparison.Ordinal);
        Assert.Contains("kept", text, StringComparison.Ordinal);
        Assert.DoesNotContain("filtered out", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "KeysGateway")]
    [InlineData("  ", "KeysGateway")]
    [InlineData("KeysGateway-Test", "KeysGateway-Test")]
    public void The_Event_Log_source_is_KeysGateway_unless_configured(string? configured, string expected)
    {
        Dictionary<string, string?> values = [];
        if (configured is not null)
        {
            values["Logging:EventLog:SourceName"] = configured;
        }

        ServiceCollection services = new();
        services.AddOptions();
        Assert.Equal(expected, services.ConfigureEventLogSource(Config(values)));
        if (OperatingSystem.IsWindows())
        {
            // As the Windows service integration does: it fills in the application name only if the source is empty.
            Assert.Equal(expected, ResolvedSource(services));
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? ResolvedSource(ServiceCollection services)
    {
        services.Configure<Microsoft.Extensions.Logging.EventLog.EventLogSettings>(s => s.SourceName ??= "KeysGateway.Server");
        using ServiceProvider sp = services.BuildServiceProvider();
        return sp.GetRequiredService<IOptions<Microsoft.Extensions.Logging.EventLog.EventLogSettings>>().Value.SourceName;
    }

    private static IConfiguration Config(Dictionary<string, string?> values) => new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        Assert.True(condition());
    }

    private FileLoggerProvider Create(FileLogOptions options)
    {
        return CreateWith(options, TimeProvider.System);
    }

    private FileLoggerProvider CreateWith(FileLogOptions options, TimeProvider time)
    {
        List<string> errors = [];
        FileLoggerProvider? provider = FileLogging.Create(options, dir, reported.Add, time, errors);
        Assert.Empty(errors);
        return provider!;
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => now;

        public void Advance(TimeSpan by) => now += by;
    }
}
