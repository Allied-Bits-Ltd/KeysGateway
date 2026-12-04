using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Logging;

/// <summary>
/// A logger factory for the components that are built before the host: their events are held in a bounded buffer
/// until <see cref="Attach"/> connects the host's factory, then replayed in order and forwarded from then on.
/// </summary>
/// <remarks>
/// The level filters of the host apply at replay, so the buffer holds every event up to <see cref="Capacity"/>;
/// further events before <see cref="Attach"/> are counted and reported as one warning. A replayed event carries the
/// time of the replay, not of the event.
/// </remarks>
internal sealed class DeferredLoggerFactory : ILoggerFactory
{
    /// <summary>The most events held before <see cref="Attach"/>.</summary>
    internal const int Capacity = 4096;

    private readonly Lock sync = new();
    private readonly List<Action<ILoggerFactory>> pending = [];
    private volatile ILoggerFactory? target;
    private int dropped;

    /// <summary>Gets a value indicating whether the host's factory is attached.</summary>
    public bool IsAttached => target is not null;

    /// <summary>Connects the host's factory: replays the held events and forwards all later ones.</summary>
    /// <param name="factory">The host's logger factory.</param>
    public void Attach(ILoggerFactory factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        lock (sync)
        {
            if (target is not null)
            {
                return;
            }

            foreach (Action<ILoggerFactory> replay in pending)
            {
                replay(factory);
            }

            pending.Clear();
            if (dropped > 0)
            {
                factory.CreateLogger(typeof(DeferredLoggerFactory).Namespace!).LogStartupEventsDropped(dropped, Capacity);
            }

            target = factory;
        }
    }

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new DeferredLogger(this, categoryName);

    /// <inheritdoc/>
    /// <remarks>Providers belong to the host's factory; this one forwards only.</remarks>
    public void AddProvider(ILoggerProvider provider) => throw new NotSupportedException();

    /// <inheritdoc/>
    public void Dispose()
    {
        // The host owns the attached factory.
    }

    private bool TryHold(Action<ILoggerFactory> replay)
    {
        lock (sync)
        {
            if (target is not null)
            {
                return false;
            }

            if (pending.Count < Capacity)
            {
                pending.Add(replay);
            }
            else
            {
                dropped++;
            }

            return true;
        }
    }

    private sealed class DeferredLogger(DeferredLoggerFactory owner, string category) : ILogger
    {
        private ILogger? resolved;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => Resolve()?.BeginScope(state);

        // Before the host exists its filters are unknown: every level is held and the filters apply at replay.
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None && (Resolve()?.IsEnabled(logLevel) ?? true);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (Resolve() is { } logger)
            {
                logger.Log(logLevel, eventId, state, exception, formatter);
                return;
            }

            string name = category;
            if (!owner.TryHold(f => f.CreateLogger(name).Log(logLevel, eventId, state, exception, formatter)))
            {
                Resolve()?.Log(logLevel, eventId, state, exception, formatter); // attached in the meantime
            }
        }

        private ILogger? Resolve()
        {
            if (resolved is not null)
            {
                return resolved;
            }

            ILoggerFactory? factory = owner.target;
            if (factory is not null)
            {
                resolved = factory.CreateLogger(category);
            }

            return resolved;
        }
    }
}
