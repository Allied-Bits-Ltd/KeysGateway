using System.Diagnostics;

using KeysGateway.Core.Translations;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Storage;

/// <summary>
/// Decides whether a material record whose document write failed with an error may be purged.
/// </summary>
/// <remarks>
/// <para>A write that fails with an error (a timeout, a broken connection, a cancellation) may still take effect later:
/// SQL Server and PostgreSQL can report an error for a COMMIT that the server received and applies afterwards, and a
/// read on another connection does not wait for it. Reading the document once and purging the record when the document
/// does not reference it would then purge the material of a version that becomes the latest one a moment later, and
/// nothing encrypted under it could ever be decrypted.</para>
/// <para>The fence makes sure that the failed write can no longer take effect before anyone purges. Every write of a
/// document is a compare-and-swap on its tag (<see cref="IMetadataStore.TryReplaceAsync"/>) or an insert that requires
/// the key to be free (<see cref="IMetadataStore.TryInsertAsync"/>), and a document's tag changes on every write and never
/// returns to an earlier value. So:</para>
/// <list type="bullet">
/// <item>When the document exists and does not reference the record, the fence writes it back unchanged with the tag
/// it just read. The tag changes, so the failed write, which expects an older tag, fails its own compare-and-swap should
/// it still arrive. If the failed write is still in progress in the database, the fence waits for its row lock and then
/// finds a changed tag; the document is read again and then references the record.</item>
/// <item>When the document is missing (a create), the fence inserts a document under the key. If that succeeds, the
/// failed insert can no longer take effect. During a request the fence inserts the document the failed write
/// meant to insert: the write then takes effect now and the record is kept. The reconciler inserts a document that
/// closes the generation instead, because the client has long had its error.</item>
/// <item>When the fence write fails because the document changed in between, the document is read again, a few times at
/// most. When the store cannot be read or written, the outcome is unknown and the record is kept.</item>
/// </list>
/// <para>This holds for every metadata store: the in-memory store and SQLite apply writes one at a time, and the SQL
/// store's insert and its <c>UPDATE … WHERE version = @expected</c> wait for a pending write of the same row.</para>
/// </remarks>
internal static class LeftoverFence
{
    /// <summary>How often the document is read again when it changes during the fence.</summary>
    internal const int MaxAttempts = 3;

    /// <summary>Finds out whether a failed write can still reference a record, and makes sure it cannot.</summary>
    /// <param name="store">The metadata store.</param>
    /// <param name="key">The document the failed write was for.</param>
    /// <param name="insert">The document to insert when the document is missing, or <see langword="null"/> to report a
    /// missing document as <see cref="RecordFate.Unknown"/>.</param>
    /// <param name="insertReferences">Whether <paramref name="insert"/> references the record (the failed write's own
    /// document) or closes the generation.</param>
    /// <param name="references">Whether a stored document references the record. May throw a
    /// <see cref="GatewayException"/> for a document that fails verification.</param>
    /// <param name="logger">The logger of the calling service.</param>
    /// <param name="engine">The engine for the log: <c>kv</c> or <c>transit</c>.</param>
    /// <param name="mount">The mount, for the log.</param>
    /// <param name="recordId">The record, for the log.</param>
    /// <returns>The record's fate.</returns>
    public static async Task<RecordFate> ResolveAsync(
        IMetadataStore store, MetaKey key, MetaDocument? insert, bool insertReferences, Func<MetaEntry, bool> references, ILogger logger, string engine, string mount, string recordId)
    {
        // Never the caller's token: a cancelled request must not leave a record half settled.
        CancellationToken none = CancellationToken.None;
        for (int attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            long start = Stopwatch.GetTimestamp();
            try
            {
                MetaEntry? entry = await store.GetAsync(key, none).ConfigureAwait(false);
                if (entry is null)
                {
                    if (insert is null)
                    {
                        Step("missing");
                        return RecordFate.Unknown;
                    }

                    if (await store.TryInsertAsync(key, insert, none).ConfigureAwait(false) is not null)
                    {
                        Step("inserted");
                        return insertReferences ? RecordFate.Committed : RecordFate.Unreferenced;
                    }

                    Step("changed");
                    continue;
                }

                if (references(entry))
                {
                    Step("referenced");
                    return RecordFate.Referenced;
                }

                if (await store.TryReplaceAsync(key, entry.Document, entry.ETag, none).ConfigureAwait(false) is not null)
                {
                    Step("fenced");
                    return RecordFate.Unreferenced;
                }

                Step("changed");
            }
            catch (Exception ex) when (ex is StorageUnavailableException or StorageConflictException or TimeoutException or OperationCanceledException or GatewayException)
            {
                Step("failed");
                return RecordFate.Unknown;
            }

            void Step(string step) => logger.LogLeftoverFenceStep(engine, mount, recordId, key.Key, attempt, step, Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 2));
        }

        return RecordFate.Unknown;
    }
}
