using System.Diagnostics;
using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Translations;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Admin;

/// <summary>
/// Requests the deletion of the material records that failed writes left behind and that nothing tracks any more: tagged
/// as destroyed, referenced by no metadata and never scheduled for deletion (finding <c>MATERIAL_LEFTOVER</c> of
/// <see cref="MetadataConsistencyChecker"/>). The KV and Transit services settle such a record while they run; their list
/// is kept in memory, so after a restart only this sweep finds it.
/// </summary>
/// <remarks>
/// <para>Why such a record is safe to delete: the services tag a record they wrote only after a fence on its document has
/// shown that no write can reference it any more, and a Destroy keeps its record referenced until the retirement has
/// requested the deletion. A record tagged as destroyed never gains a reference.</para>
/// <para>The order matters: the material store is listed first, then the consistency check reads every document. A
/// record listed as destroyed and not scheduled for deletion is therefore deleted only if no document read after the
/// listing refers to it. Records younger than the minimum age are left for a later sweep, and the sweep does nothing in
/// a namespace whose check finds errors: an unreadable document could hold the only reference.</para>
/// <para>The deletion follows the namespace's destroy policy: a purge under <see cref="DestroyMode.Purge"/>, else the
/// backend's recovery window (the grace of <see cref="DestroyMode.Grace"/> is for keys that were in use; these never were).</para>
/// </remarks>
public static class LeftoverSweep
{
    /// <summary>The finding code of such a record in the consistency report.</summary>
    public const string FindingCode = "MATERIAL_LEFTOVER";

    /// <summary>The default minimum age of a record before the sweep deletes it.</summary>
    public static readonly TimeSpan DefaultMinimumAge = TimeSpan.FromHours(1);

    /// <summary>Requests the deletion of the leftover records of one namespace.</summary>
    /// <param name="ns">The namespace.</param>
    /// <param name="time">The clock, for the age of the records.</param>
    /// <param name="minimumAge">The age a record must have reached; records without a creation time are left alone.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>
    /// The number of records whose deletion was requested, and whether the sweep ran to the end: a namespace whose
    /// consistency check finds errors is skipped, and a caller should try again sooner than after a completed sweep.
    /// </returns>
    public static async Task<LeftoverSweepResult> SweepAsync(GatewayNamespace ns, TimeProvider time, TimeSpan minimumAge, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        long started = Stopwatch.GetTimestamp();
        MaterialPartition partition = new(ns.Id);
        DateTimeOffset now = time.GetUtcNow();
        HashSet<string> candidates = new(StringComparer.Ordinal);
        await foreach (MaterialRecordInfo info in ns.Material.ListAsync(partition, cancellationToken).ConfigureAwait(false))
        {
            if (info.IsDestroyed && !info.IsPendingDeletion && info.CreatedOn is { } created && now - created >= minimumAge)
            {
                candidates.Add(info.Id.Value);
            }
        }

        int deleted = 0;
        if (candidates.Count > 0)
        {
            ConsistencyReport report = await MetadataConsistencyChecker.CheckAsync(ns, deep: false, logger, cancellationToken).ConfigureAwait(false);
            int errors = report.Findings.Count(f => f.Severity == FindingSeverity.Error);
            if (errors > 0)
            {
                logger.LogLeftoverSweepSkipped(ns.Id.Value, errors);
                return new LeftoverSweepResult(0, Completed: false);
            }

            DestroyPolicy policy = ns.Options.DestroyPolicy;
            DeletionMode mode = policy.Mode == DestroyMode.Purge ? DeletionMode.Purge : DeletionMode.Window(policy.BackendRecoveryDays);
            string modeCode = policy.Mode == DestroyMode.Purge ? "purge" : string.Create(CultureInfo.InvariantCulture, $"window-{policy.BackendRecoveryDays}"); // fixed text: machine-readable code
            foreach (ConsistencyFinding finding in report.Findings.Where(f => string.Equals(f.Code, FindingCode, StringComparison.Ordinal) && candidates.Contains(f.Subject)))
            {
                if (!MaterialRecordId.TryParse(finding.Subject, out MaterialRecordId id))
                {
                    continue;
                }

                try
                {
                    await ns.Material.ScheduleDeletionAsync(partition, id, mode, cancellationToken).ConfigureAwait(false);
                    logger.LogLeftoverSweepDeleted(id.Value, ns.Id.Value, modeCode);
                    deleted++;
                }
                catch (Exception ex) when (ex is StorageConflictException or StorageUnavailableException)
                {
                    logger.LogLeftoverSweepDeleteFailed(id.Value, ns.Id.Value, ex.GetType().Name);
                }
            }
        }

        logger.LogLeftoverSweepRun(ns.Id.Value, candidates.Count, (int)minimumAge.TotalMinutes, deleted, Math.Round(Stopwatch.GetElapsedTime(started).TotalMilliseconds, 2));
        return new LeftoverSweepResult(deleted, Completed: true);
    }
}

/// <summary>The result of <see cref="LeftoverSweep.SweepAsync"/>.</summary>
/// <param name="Deleted">The number of records whose deletion was requested.</param>
/// <param name="Completed">
/// <see langword="true"/> if the sweep ran to the end; <see langword="false"/> if it was skipped because the consistency
/// check found errors, which may be temporary (an eventually consistent listing, a destroy during the check).
/// </param>
public readonly record struct LeftoverSweepResult(int Deleted, bool Completed);
