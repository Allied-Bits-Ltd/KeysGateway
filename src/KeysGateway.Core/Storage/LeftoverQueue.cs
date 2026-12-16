namespace KeysGateway.Core.Storage;

/// <summary>
/// The material records that a service could not settle at once (see <see cref="Leftover"/>), for the reconciler. Held
/// in memory only: a restart forgets them, and <c>admin check</c> then reports such a record as unreferenced.
/// </summary>
/// <param name="capacity">The most records held; beyond it a record is not tracked.</param>
internal sealed class LeftoverQueue(int capacity = LeftoverQueue.DefaultCapacity)
{
    /// <summary>The default capacity.</summary>
    internal const int DefaultCapacity = 10_000;

    private readonly List<Leftover> items = [];
    private readonly Lock sync = new();

    /// <summary>Gets the most records held.</summary>
    public int Capacity { get; } = capacity;

    /// <summary>Gets the number of records held.</summary>
    public int Count
    {
        get
        {
            lock (sync)
            {
                return items.Count;
            }
        }
    }

    /// <summary>Adds a record, unless the queue is full or holds the record already (it is then replaced).</summary>
    /// <param name="leftover">The record.</param>
    /// <returns><see langword="true"/> if the record is held.</returns>
    public bool TryAdd(Leftover leftover)
    {
        lock (sync)
        {
            int index = items.FindIndex(l => l.Namespace == leftover.Namespace && string.Equals(l.RecordId, leftover.RecordId, StringComparison.Ordinal));
            if (index >= 0)
            {
                items[index] = leftover;
                return true;
            }

            if (items.Count >= Capacity)
            {
                return false;
            }

            items.Add(leftover);
            return true;
        }
    }

    /// <summary>Puts back a record taken with <see cref="TakeAll"/>, unless the queue is full or holds the record again
    /// (the held one is then kept).</summary>
    /// <param name="leftover">The record.</param>
    /// <returns><see langword="true"/> if the record is held.</returns>
    public bool TryRestore(Leftover leftover)
    {
        lock (sync)
        {
            if (items.Exists(l => l.Namespace == leftover.Namespace && string.Equals(l.RecordId, leftover.RecordId, StringComparison.Ordinal)))
            {
                return true;
            }

            if (items.Count >= Capacity)
            {
                return false;
            }

            items.Add(leftover);
            return true;
        }
    }

    /// <summary>Removes and returns the records of one namespace.</summary>
    /// <param name="ns">The namespace.</param>
    /// <returns>The records, in the order they were added.</returns>
    public List<Leftover> TakeAll(NamespaceId ns)
    {
        lock (sync)
        {
            List<Leftover> taken = [.. items.Where(l => l.Namespace == ns)];
            items.RemoveAll(l => l.Namespace == ns);
            return taken;
        }
    }
}
