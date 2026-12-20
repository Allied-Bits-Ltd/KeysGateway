using KeysGateway.Storage;

namespace KeysGateway.Core.Tests;

/// <summary>
/// A metadata store whose next insert or replace fails with an error, either before the write (it did not take effect)
/// or after it (it took effect, as when a timeout hides a write the store applied), or that holds the write back and
/// applies it later (as when a COMMIT reached the database before the connection broke). It also counts reads and can
/// fail them.
/// </summary>
internal sealed class FailingMetadataStore(IMetadataStore inner) : IMetadataStore
{
    private int failNextInsert;
    private int failNextReplace;
    private int reads;
    private bool landOnNextRead;
    private Func<Task<ETag?>>? delayed;

    /// <summary>Gets or sets a value indicating whether every read fails.</summary>
    public bool FailReads { get; set; }

    /// <summary>Gets or sets an action that runs when a write fails (for example, to advance a clock).</summary>
    public Action? OnFailure { get; set; }

    /// <summary>Gets the number of reads so far.</summary>
    public int Reads => Volatile.Read(ref reads);

    /// <inheritdoc/>
    public MetadataStoreCapabilities Capabilities => inner.Capabilities;

    /// <summary>Makes the next insert fail.</summary>
    /// <param name="afterWrite">Whether the insert takes effect before the error.</param>
    public void FailNextInsert(bool afterWrite = false) => failNextInsert = afterWrite ? 2 : 1;

    /// <summary>Makes the next replace fail.</summary>
    /// <param name="afterWrite">Whether the replace takes effect before the error.</param>
    public void FailNextReplace(bool afterWrite = false) => failNextReplace = afterWrite ? 2 : 1;

    /// <summary>Gets a value indicating whether a held-back write waits to be applied.</summary>
    public bool HoldsWrite => Volatile.Read(ref delayed) is not null;

    /// <summary>Gets the result of the held-back write once it was applied: its new tag, or null if it lost its compare-and-swap.</summary>
    public ETag? DelayedResult { get; private set; }

    /// <summary>
    /// Makes the next insert fail with an error without taking effect, and holds it back: it takes effect right after the
    /// next read (that read still returns what was there before), or when <see cref="LandAsync"/> is called.
    /// </summary>
    /// <param name="onNextRead">Whether the write lands right after the next read rather than on <see cref="LandAsync"/>.</param>
    public void DelayNextInsert(bool onNextRead) => (failNextInsert, landOnNextRead) = (3, onNextRead);

    /// <summary>As <see cref="DelayNextInsert"/>, for the next replace; it keeps its compare-and-swap condition.</summary>
    /// <param name="onNextRead">Whether the write lands right after the next read rather than on <see cref="LandAsync"/>.</param>
    public void DelayNextReplace(bool onNextRead) => (failNextReplace, landOnNextRead) = (3, onNextRead);

    /// <summary>Applies the held-back write now, as the database would when the delayed COMMIT arrives.</summary>
    /// <returns>The new tag, or null if the write lost its compare-and-swap.</returns>
    public async Task<ETag?> LandAsync()
    {
        Func<Task<ETag?>> write = Interlocked.Exchange(ref delayed, null) ?? throw new InvalidOperationException("no write is held back");
        DelayedResult = await write();
        return DelayedResult;
    }

    /// <summary>Sets the read counter to zero.</summary>
    public void ResetReads() => Volatile.Write(ref reads, 0);

    /// <inheritdoc/>
    public async Task<ETag?> TryInsertAsync(MetaKey key, MetaDocument document, CancellationToken cancellationToken)
    {
        int mode = Interlocked.Exchange(ref failNextInsert, 0);
        if (mode == 2)
        {
            await inner.TryInsertAsync(key, document, cancellationToken);
        }
        else if (mode == 3)
        {
            delayed = () => inner.TryInsertAsync(key, document, CancellationToken.None);
        }

        if (mode != 0)
        {
            OnFailure?.Invoke();
            throw new StorageUnavailableException("insert failed in the test store");
        }

        return await inner.TryInsertAsync(key, document, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<MetaEntry?> GetAsync(MetaKey key, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref reads);
        if (FailReads)
        {
            throw new StorageUnavailableException("read failed in the test store");
        }

        MetaEntry? entry = await inner.GetAsync(key, cancellationToken);
        if (landOnNextRead && HoldsWrite)
        {
            // The delayed write lands just after the caller read: the caller sees the state before it.
            landOnNextRead = false;
            await LandAsync();
        }

        return entry;
    }

    /// <inheritdoc/>
    public async Task<ETag?> TryReplaceAsync(MetaKey key, MetaDocument document, ETag expected, CancellationToken cancellationToken)
    {
        int mode = Interlocked.Exchange(ref failNextReplace, 0);
        if (mode == 2)
        {
            await inner.TryReplaceAsync(key, document, expected, cancellationToken);
        }
        else if (mode == 3)
        {
            delayed = () => inner.TryReplaceAsync(key, document, expected, CancellationToken.None);
        }

        if (mode != 0)
        {
            OnFailure?.Invoke();
            throw new StorageUnavailableException("replace failed in the test store");
        }

        return await inner.TryReplaceAsync(key, document, expected, cancellationToken);
    }

    /// <inheritdoc/>
    public IAsyncEnumerable<MetaEntry> QueryAsync(MetaPartition partition, MetaFilter filter, MetaPage page, CancellationToken cancellationToken)
        => inner.QueryAsync(partition, filter, page, cancellationToken);
}
