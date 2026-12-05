using System.Runtime.CompilerServices;
using KeysGateway.Core.Translations;
using KeysGateway.Storage;

namespace KeysGateway.Core.Storage.InMemory;

/// <summary>
/// A thread-safe, non-durable <see cref="IMaterialStore"/> for tests and development.
/// </summary>
/// <remarks>
/// Records are created once and never overwritten. A recoverable deletion hides the record until the window ends
/// (after which it is gone) or the deletion is cancelled. Payload buffers are copied on the way in and on the way out.
/// </remarks>
public sealed class InMemoryMaterialStore : IMaterialStore
{
    /// <summary>The largest record payload accepted, in bytes.</summary>
    public const int MaxRecordSize = 64 * 1024;

    /// <summary>The longest recoverable deletion window, in days.</summary>
    public const int MaxDeletionWindowDays = 30;

    private static readonly MaterialStoreCapabilities StoreCapabilities = new(
        "in-memory",
        MaxRecordSize,
        MinDeletionWindowDays: 0,
        MaxDeletionWindowDays,
        SupportsPurge: true,
        IsDurableReplicated: false);

    private readonly Lock sync = new();
    private readonly Dictionary<(string Namespace, string Id), StoredRecord> records = new();
    private readonly TimeProvider timeProvider;

    /// <summary>Initializes a new instance of the <see cref="InMemoryMaterialStore"/> class.</summary>
    public InMemoryMaterialStore()
        : this(TimeProvider.System)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="InMemoryMaterialStore"/> class.</summary>
    /// <param name="timeProvider">The clock used for creation and deletion dates.</param>
    public InMemoryMaterialStore(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        this.timeProvider = timeProvider;
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <inheritdoc/>
    public MaterialStoreCapabilities Capabilities => StoreCapabilities;

    /// <inheritdoc/>
    public Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.Payload.Length > MaxRecordSize)
        {
            throw new ArgumentException(CoreMessages.RecordTooLarge.CurrentValue, nameof(record));
        }

        cancellationToken.ThrowIfCancellationRequested();
        (string, string) key = Key(partition, id);
        StoredRecord stored = new(record.FormatVersion, record.Payload.ToArray(), timeProvider.GetUtcNow());
        lock (sync)
        {
            if (TryGetLive(key, out StoredRecord? existing))
            {
                // Identical content is a retry of the same put, as in the cloud stores; anything else is a conflict.
                if (existing.DeletionDate is null && !existing.IsDestroyed && existing.FormatVersion == record.FormatVersion
                    && existing.Payload.AsSpan().SequenceEqual(stored.Payload))
                {
                    Logger.LogInMemoryMaterialOperation(nameof(PutAsync), id.Value, key.Item1, "identical-retry");
                    return Task.CompletedTask;
                }

                Logger.LogInMemoryMaterialOperation(nameof(PutAsync), id.Value, key.Item1, "conflict");
                throw new StorageConflictException(CoreMessages.RecordExists.CurrentValue);
            }

            records.Add(key, stored);
        }

        Logger.LogInMemoryMaterialOperation(nameof(PutAsync), id.Value, key.Item1, "stored");
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (sync)
        {
            if (!TryGetLive(Key(partition, id), out StoredRecord? stored) || stored.DeletionDate is not null || stored.IsDestroyed)
            {
                Logger.LogInMemoryMaterialOperation(nameof(GetAsync), id.Value, partition.Namespace.Value, stored is null ? "absent" : "hidden");
                return Task.FromResult<ProtectedRecord?>(null);
            }

            Logger.LogInMemoryMaterialOperation(nameof(GetAsync), id.Value, partition.Namespace.Value, "found");
            return Task.FromResult<ProtectedRecord?>(new ProtectedRecord(stored.FormatVersion, (byte[])stored.Payload.Clone()));
        }
    }

    /// <inheritdoc/>
    public Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        switch (mode.Kind)
        {
            case DeletionKind.Purge:
                break;
            case DeletionKind.Window when mode.WindowDays is >= 0 and <= MaxDeletionWindowDays:
                break;
            case DeletionKind.Window:
                throw new ArgumentOutOfRangeException(nameof(mode), mode.WindowDays, CoreMessages.DeletionWindowOutOfRange.CurrentValue);
            default:
                throw new ArgumentException(CoreMessages.DeletionModeInvalid.CurrentValue, nameof(mode));
        }

        cancellationToken.ThrowIfCancellationRequested();
        (string, string) key = Key(partition, id);
        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (sync)
        {
            if (!TryGetLive(key, out StoredRecord? stored))
            {
                Logger.LogInMemoryMaterialOperation(nameof(ScheduleDeletionAsync), id.Value, key.Item1, "absent");
                return Task.FromResult<DateTimeOffset?>(null);
            }

            if (mode.Kind == DeletionKind.Purge)
            {
                records.Remove(key);
                Logger.LogInMemoryMaterialOperation(nameof(ScheduleDeletionAsync), id.Value, key.Item1, "purged");
                return Task.FromResult<DateTimeOffset?>(now);
            }

            DateTimeOffset deletionDate = stored.DeletionDate ?? now.AddDays(mode.WindowDays);
            records[key] = stored with { DeletionDate = deletionDate };
            Logger.LogInMemoryMaterialOperation(nameof(ScheduleDeletionAsync), id.Value, key.Item1, "window");
            return Task.FromResult<DateTimeOffset?>(deletionDate);
        }
    }

    /// <inheritdoc/>
    public Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        (string, string) key = Key(partition, id);
        lock (sync)
        {
            if (!TryGetLive(key, out StoredRecord? stored) || stored.DeletionDate is null)
            {
                Logger.LogInMemoryMaterialOperation(nameof(CancelDeletionAsync), id.Value, key.Item1, "nothing-pending");
                return Task.FromResult(false);
            }

            records[key] = stored with { DeletionDate = null };
            Logger.LogInMemoryMaterialOperation(nameof(CancelDeletionAsync), id.Value, key.Item1, "cancelled");
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc/>
    public Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        (string, string) key = Key(partition, id);
        lock (sync)
        {
            if (TryGetLive(key, out StoredRecord? stored))
            {
                records[key] = stored with { IsDestroyed = true };
                Logger.LogInMemoryMaterialOperation(nameof(MarkDestroyedAsync), id.Value, key.Item1, "tagged");
            }
            else
            {
                Logger.LogInMemoryMaterialOperation(nameof(MarkDestroyedAsync), id.Value, key.Item1, "absent");
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        string ns = Namespace(partition);
        cancellationToken.ThrowIfCancellationRequested();
        List<MaterialRecordInfo> listed = new();
        lock (sync)
        {
            foreach ((string Namespace, string Id) key in records.Keys.Where(k => string.Equals(k.Namespace, ns, StringComparison.Ordinal)).ToList())
            {
                if (TryGetLive(key, out StoredRecord? stored))
                {
                    _ = MaterialRecordId.TryParse(key.Id, out MaterialRecordId recordId);
                    listed.Add(new MaterialRecordInfo(recordId, stored.CreatedOn, stored.IsDestroyed, stored.DeletionDate is not null));
                }
            }
        }

        listed.Sort((a, b) => string.CompareOrdinal(a.Id.Value, b.Id.Value));
        Logger.LogInMemoryMaterialListed(listed.Count, ns);
        foreach (MaterialRecordInfo info in listed)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return info;
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    private static string Namespace(MaterialPartition partition)
        => partition.Namespace.IsDefault ? throw new ArgumentException(CoreMessages.PartitionUninitialized.CurrentValue, nameof(partition)) : partition.Namespace.Value;

    private static (string Namespace, string Id) Key(MaterialPartition partition, MaterialRecordId id)
    {
        if (id.IsDefault)
        {
            throw new ArgumentException(CoreMessages.RecordIdUninitialized.CurrentValue, nameof(id));
        }

        return (Namespace(partition), id.Value);
    }

    /// <summary>Finds a record, removing it if its deletion window has ended. Must be called under the lock.</summary>
    private bool TryGetLive((string Namespace, string Id) key, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out StoredRecord? stored)
    {
        if (!records.TryGetValue(key, out stored))
        {
            return false;
        }

        if (stored.DeletionDate is { } deletionDate && deletionDate <= timeProvider.GetUtcNow())
        {
            records.Remove(key);
            Logger.LogInMemoryMaterialExpired(key.Id, key.Namespace);
            stored = null;
            return false;
        }

        return true;
    }

    private sealed record StoredRecord(int FormatVersion, byte[] Payload, DateTimeOffset CreatedOn)
    {
        public DateTimeOffset? DeletionDate { get; init; }

        public bool IsDestroyed { get; init; }
    }
}
