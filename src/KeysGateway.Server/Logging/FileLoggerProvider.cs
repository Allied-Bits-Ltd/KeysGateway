using System.Threading.Channels;

using KeysGateway.Server.Translations;
using KeysGateway.Storage.Sqlite;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Writes log messages to a file that is rolled over at a size limit. Logging never waits for the disk: messages go
/// into a bounded queue that one background task writes; when the queue is full the oldest are dropped. A failed write
/// never stops the gateway: it is reported once (on standard error and, once the host runs, as event 5305 through the
/// other log outputs), messages are counted as lost until the file can be written again (retried every few seconds),
/// and the count is then written to the file.
/// </summary>
/// <remarks>
/// The directory, if the provider creates it, and the files are readable by the owning account only (0700 and 0600)
/// on Linux and macOS; on Windows they inherit the ACL of their directory.
/// </remarks>
[ProviderAlias("File")]
internal sealed class FileLoggerProvider : ILoggerProvider
{
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan DrainTimeout = TimeSpan.FromSeconds(3);

    private readonly Channel<FileLogEntry> queue;
    private readonly Func<FileLogEntry, byte[]> format;
    private readonly Action<string> report;
    private readonly TimeProvider time;
    private readonly long rollSize;
    private readonly int retainedFiles;
    private readonly string directory;
    private readonly string stem;
    private readonly string extension;
    private readonly CancellationTokenSource stop = new();
    private readonly Task worker;
    private ILogger? diagnostics;
    private FileStream? stream;
    private long size;
    private bool failing;
    private DateTimeOffset nextAttempt;
    private DateTimeOffset nextRoll;
    private bool rollFailing;
    private int dropped;
    private int lost;
    private int disposed;

    /// <summary>Initializes a new instance of the <see cref="FileLoggerProvider"/> class.</summary>
    /// <param name="path">The full path of the log file.</param>
    /// <param name="options">Validated options.</param>
    /// <param name="report">Writes a line about write failures (to standard error).</param>
    /// <param name="time">The clock.</param>
    public FileLoggerProvider(string path, FileLogOptions options, Action<string> report, TimeProvider time)
    {
        FilePath = path;
        directory = System.IO.Path.GetDirectoryName(path)!;
        stem = System.IO.Path.GetFileNameWithoutExtension(path);
        extension = System.IO.Path.GetExtension(path);
        rollSize = options.RollSizeBytes;
        retainedFiles = options.RetainedFiles;
        format = string.Equals(options.FormatterName, FileLogOptions.JsonFormat, StringComparison.OrdinalIgnoreCase)
            ? FileLogFormatter.FormatJson
            : FileLogFormatter.FormatText;
        this.report = report;
        this.time = time;
        queue = Channel.CreateBounded<FileLogEntry>(
            new BoundedChannelOptions(options.QueueCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true },
            _ => Interlocked.Increment(ref dropped));
        worker = Task.Run(() => WriteLoopAsync(stop.Token), CancellationToken.None);
    }

    /// <summary>Gets the full path of the log file.</summary>
    public string FilePath { get; }

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new FileLogger(categoryName, this);

    /// <summary>Also reports write failures through the log (event 5305), for when standard error goes nowhere.</summary>
    /// <param name="logger">The logger; its messages reach the other outputs (Event Log, journal, syslog).</param>
    public void ReportThrough(ILogger logger) => Volatile.Write(ref diagnostics, logger);

    /// <summary>Gets the path of a rolled-over file.</summary>
    /// <param name="index">1 for the newest.</param>
    /// <returns>The path.</returns>
    internal string RolledPath(int index)
        => System.IO.Path.Combine(directory, stem + "." + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + extension);

    /// <summary>Writes the queued messages (waiting up to a few seconds), then closes the file.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        queue.Writer.TryComplete();
        if (!worker.Wait(DrainTimeout, CancellationToken.None))
        {
            stop.Cancel();
            _ = worker.Wait(DrainTimeout, CancellationToken.None);
        }

        stop.Dispose();
    }

    private void Enqueue(FileLogEntry entry) => queue.Writer.TryWrite(entry);

    private async Task WriteLoopAsync(CancellationToken ct)
    {
        try
        {
            while (await queue.Reader.WaitToReadAsync(ct).ConfigureAwait(false))
            {
                while (queue.Reader.TryRead(out FileLogEntry entry))
                {
                    Write(entry);
                }

                Flush();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Stopped at shutdown with messages still queued.
        }
        finally
        {
            Close();
        }
    }

    private void Write(FileLogEntry entry)
    {
        if (stream is null && !TryOpen())
        {
            Interlocked.Increment(ref lost);
            return;
        }

        int missed = Interlocked.Exchange(ref lost, 0) + Interlocked.Exchange(ref dropped, 0);
        try
        {
            if (missed > 0)
            {
                Append(format(new FileLogEntry(time.GetUtcNow(), LogLevel.Warning, typeof(FileLoggerProvider).FullName!, default, ServerMessages.FileLogMessagesLost.Filled(missed), null)));
                missed = 0;
            }

            Append(format(entry));
            if (failing)
            {
                failing = false;
                report(ServerMessages.FileLogWriteResumed.Filled(FilePath));
                Volatile.Read(ref diagnostics)?.LogFileLogResumed(FilePath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Interlocked.Add(ref lost, missed + 1);
            Fail(ex);
        }
    }

    private void Append(byte[] line)
    {
        if (size > 0 && size + line.Length > rollSize && time.GetUtcNow() >= nextRoll)
        {
            Roll();
        }

        stream!.Write(line);
        size += line.Length;
    }

    private void Flush()
    {
        try
        {
            stream?.Flush();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Fail(ex);
        }
    }

    private bool TryOpen()
    {
        if (failing && time.GetUtcNow() < nextAttempt)
        {
            return false;
        }

        try
        {
            OwnerOnlyFiles.CreateDirectory(directory);
            Open();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Fail(ex);
            return false;
        }
    }

    private void Open()
    {
        FileStreamOptions options = new()
        {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.Read | FileShare.Delete, // operators can read (tail) the file while it is written
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            OwnerOnlyFiles.Restrict(FilePath); // a file left by an earlier version or an operator
        }

        stream = new FileStream(FilePath, options);
        size = stream.Length;
    }

    /// <summary>
    /// Closes the file, shifts <c>name.N.log</c> to <c>name.N+1.log</c> (dropping the oldest) and starts a new file. If
    /// a file cannot be renamed (on Windows, a reader may hold it open without delete sharing), writing goes on in the
    /// current file and the roll-over is retried a few seconds later.
    /// </summary>
    private void Roll()
    {
        Close();
        try
        {
            if (retainedFiles == 0)
            {
                File.Delete(FilePath);
            }
            else
            {
                for (int i = retainedFiles - 1; i >= 1; i--)
                {
                    if (File.Exists(RolledPath(i)))
                    {
                        File.Move(RolledPath(i), RolledPath(i + 1), overwrite: true);
                    }
                }

                File.Move(FilePath, RolledPath(1), overwrite: true);
            }

            rollFailing = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            nextRoll = time.GetUtcNow() + RetryInterval;
            if (!rollFailing)
            {
                rollFailing = true;
                string reason = ex.GetType().Name + ": " + ex.Message;
                report(ServerMessages.FileLogRollFailed.Filled(FilePath, reason));
                Volatile.Read(ref diagnostics)?.LogFileLogRollFailed(FilePath, reason);
            }
        }

        Open();
    }

    private void Fail(Exception ex)
    {
        Close();
        nextAttempt = time.GetUtcNow() + RetryInterval;
        if (failing)
        {
            return;
        }

        failing = true;
        string reason = ex.GetType().Name + ": " + ex.Message;
        report(ServerMessages.FileLogWriteFailed.Filled(FilePath, reason));
        Volatile.Read(ref diagnostics)?.LogFileLogWriteFailed(FilePath, reason);
    }

    private void Close()
    {
        FileStream? current = stream;
        stream = null;
        size = 0;
        try
        {
            current?.Dispose();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The data that could not be flushed is lost; the failure was or will be reported.
        }
    }

    private sealed class FileLogger(string category, FileLoggerProvider owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        // The level and category filters of Logging:File:LogLevel are applied by the logger factory.
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            ArgumentNullException.ThrowIfNull(formatter);
            owner.Enqueue(new FileLogEntry(owner.time.GetUtcNow(), logLevel, category, eventId, formatter(state, exception), exception?.ToString()));
        }
    }
}
