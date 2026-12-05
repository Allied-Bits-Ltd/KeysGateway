using System.Threading.Channels;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Sends log messages to a syslog server or the local syslog socket. Logging never waits for the network: messages go
/// into a bounded queue that one background task sends; when the queue is full the oldest message is dropped, and the
/// number dropped is reported to the server once sending works again. Send failures are reported on standard error
/// (never through the log, which would loop), once per outage.
/// </summary>
[ProviderAlias("Syslog")]
internal sealed class SyslogLoggerProvider : ILoggerProvider
{
    private static readonly TimeSpan FirstRetry = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan LastRetry = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DrainTimeout = TimeSpan.FromSeconds(3);

    private readonly Channel<SyslogEntry> queue;
    private readonly Func<SyslogEntry, byte[]> format;
    private readonly SyslogTransport transport;
    private readonly Action<string> report;
    private readonly TimeProvider time;
    private readonly IDisposable? owned;
    private readonly CancellationTokenSource stop = new();
    private readonly Task worker;
    private int dropped;
    private int disposed;

    /// <summary>Initializes a new instance of the <see cref="SyslogLoggerProvider"/> class.</summary>
    /// <param name="options">Validated options.</param>
    /// <param name="kind">The transport kind.</param>
    /// <param name="transport">The transport; the provider owns it.</param>
    /// <param name="report">Writes a line about send failures (to standard error).</param>
    /// <param name="time">The clock.</param>
    /// <param name="owned">Something to dispose with the provider (the client certificate), or <see langword="null"/>.</param>
    public SyslogLoggerProvider(SyslogOptions options, SyslogTransportKind kind, SyslogTransport transport, Action<string> report, TimeProvider time, IDisposable? owned = null)
    {
        SyslogFormatter formatter = new(options, Environment.ProcessId);
        format = kind == SyslogTransportKind.Local ? formatter.FormatLocal : formatter.Format5424;
        this.transport = transport;
        this.report = report;
        this.time = time;
        this.owned = owned;
        queue = Channel.CreateBounded<SyslogEntry>(
            new BoundedChannelOptions(options.QueueCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true },
            _ => Interlocked.Increment(ref dropped));
        worker = Task.Run(() => SendLoopAsync(stop.Token), CancellationToken.None);
    }

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new SyslogLogger(categoryName, this);

    /// <summary>Sends the queued messages (waiting up to a few seconds), then closes the connection.</summary>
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
        transport.DisposeAsync().AsTask().GetAwaiter().GetResult();
        owned?.Dispose();
    }

    private void Enqueue(LogLevel level, string category, EventId eventId, string text)
        => queue.Writer.TryWrite(new SyslogEntry(time.GetUtcNow(), level, category, eventId, text));

    private async Task SendLoopAsync(CancellationToken ct)
    {
        bool failing = false;
        TimeSpan delay = FirstRetry;
        try
        {
            await foreach (SyslogEntry entry in queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                while (true)
                {
                    try
                    {
                        int lost = Volatile.Read(ref dropped);
                        if (lost > 0)
                        {
                            await transport.SendAsync(
                                format(new SyslogEntry(time.GetUtcNow(), LogLevel.Warning, typeof(SyslogLoggerProvider).FullName!, default, ServerMessages.SyslogMessagesDropped.Filled(lost))),
                                ct).ConfigureAwait(false);
                            Interlocked.Add(ref dropped, -lost);
                        }

                        await transport.SendAsync(format(entry), ct).ConfigureAwait(false);
                        if (failing)
                        {
                            failing = false;
                            delay = FirstRetry;
                            report(ServerMessages.SyslogSendResumed.Filled(transport.Endpoint));
                        }

                        break;
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
                    {
                        if (!failing)
                        {
                            failing = true;
                            report(ServerMessages.SyslogSendFailed.Filled(transport.Endpoint, ex.GetType().Name + ": " + ex.Message));
                        }

                        await transport.ResetAsync().ConfigureAwait(false);
                        await Task.Delay(delay, time, ct).ConfigureAwait(false);
                        delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, LastRetry.Ticks));
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Stopped at shutdown with messages still queued.
        }
    }

    private sealed class SyslogLogger(string category, SyslogLoggerProvider owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        // The level and category filters of Logging:Syslog:LogLevel are applied by the logger factory.
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            ArgumentNullException.ThrowIfNull(formatter);
            string text = formatter(state, exception);
            if (exception is not null)
            {
                text = text + Environment.NewLine + exception;
            }

            owner.Enqueue(logLevel, category, eventId, text);
        }
    }
}
