using System.Collections.Concurrent;
using System.Security.Cryptography;

using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Private helpers are ordered by the flow they implement rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Core.Objects;

/// <content>
/// Lifecycle operations: Create, Activate, Revoke, Destroy, attribute updates and destroyed-material reconciliation
/// according to the namespace's destroy policy. Every change is a compare-and-swap on the metadata document, and state transitions are validated
/// inside the CAS loop, so a racing Activate can never resurrect a Destroyed object.
/// </content>
public sealed partial class ManagedObjectService
{
    private const int MaxCasAttempts = 8;

    // How many objects whose material retirement the backend refuses are remembered, so that event 1008 is a warning
    // once per object and process rather than on every reconciler pass. Beyond this the set starts over.
    private const int MaxRefusedRetirementsTracked = 10000;
    private const string OpActivate = "activate";
    private const string OpRevoke = "revoke";
    private const string OpDestroy = "destroy";
    private const string OpUpdateAttributes = "update-attributes";

    // Namespace and object identifiers of destroyed objects whose material retirement was refused (see LogRetirementRefused).
    private readonly ConcurrentDictionary<string, byte> refusedRetirements = new(StringComparer.Ordinal);

    /// <summary>Generates a new symmetric key (KMIP Create).</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new object's metadata.</returns>
    public Task<ManagedObject> CreateAsync(GatewayPrincipal principal, CreateKeyRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(request);
        return RunAsync(OpCreate, principal, () => CreateCoreAsync(principal, request, cancellationToken));
    }

    private async Task<ManagedObject> CreateCoreAsync(GatewayPrincipal principal, CreateKeyRequest request, CancellationToken cancellationToken)
    {
        Demand(principal, GatewayPermissions.Create, OpCreate);
        if (!string.Equals(request.Algorithm, "AES", StringComparison.Ordinal))
        {
            throw new GatewayException(GatewayError.NotSupported, new LocalizedMessage(c => CoreMessages.OnlyAesKeysGenerated.GetValue(c)));
        }

        if (request.LengthBits is not (128 or 192 or 256))
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.AesKeyLengthInvalid.GetValue(c)));
        }

        byte[] buffer = RandomNumberGenerator.GetBytes(request.LengthBits / 8);
        try
        {
            using KeyMaterial material = KeyMaterial.CopyFrom(buffer);
            return await RegisterCoreAsync(
                principal,
                new RegisterRequest
                {
                    Kind = ManagedObjectKind.SymmetricKey,
                    Material = material,
                    Algorithm = request.Algorithm,
                    LengthBits = request.LengthBits,
                    UsageMask = request.UsageMask,
                    Names = request.Names,
                    Groups = request.Groups,
                    ActivationDate = request.ActivationDate,
                    ProtocolAttributes = request.ProtocolAttributes,
                },
                OpCreate,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>Activates a Pre-Active object (KMIP Activate).</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The updated metadata.</returns>
    public Task<ManagedObject> ActivateAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        static ManagedObject Activate(ManagedObject obj, DateTimeOffset now) => obj.State switch
        {
            ObjectState.PreActive => obj with { State = ObjectState.Active, ActivationDate = now },
            ObjectState.Destroyed or ObjectState.DestroyedCompromised => throw new GatewayException(GatewayError.ObjectDestroyed, new LocalizedMessage(c => CoreMessages.ObjectDestroyed.GetValue(c))),
            _ => throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.ActivateRequiresPreActive.GetValue(c))),
        };

        return RunAsync(OpActivate, principal, () => ChangeAsync(principal, Open(principal, GatewayPermissions.Lifecycle, OpActivate), id, OpActivate, Activate, cancellationToken));
    }

    /// <summary>Revokes an object (KMIP Revoke).</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="revocation">The revocation.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The updated metadata.</returns>
    /// <remarks>
    /// A compromise moves Pre-Active, Active and Deactivated objects to Compromised and Destroyed objects to Destroyed
    /// Compromised. Any other reason moves an Active object to Deactivated; other states are refused.
    /// </remarks>
    public Task<ManagedObject> RevokeAsync(GatewayPrincipal principal, string id, RevocationRequest revocation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(revocation);

        ManagedObject Revoke(ManagedObject obj, DateTimeOffset now)
        {
            ManagedObject revoked = obj with { RevocationReasonCode = revocation.ReasonCode, RevocationMessage = revocation.Message };
            if (revocation.Compromise)
            {
                ObjectState next = obj.State switch
                {
                    ObjectState.PreActive or ObjectState.Active or ObjectState.Deactivated => ObjectState.Compromised,
                    ObjectState.Destroyed => ObjectState.DestroyedCompromised,
                    _ => throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.ObjectAlreadyCompromised.GetValue(c))),
                };
                return revoked with
                {
                    State = next,
                    CompromiseDate = now,
                    CompromiseOccurrenceDate = revocation.CompromiseOccurrenceDate ?? obj.Created,
                };
            }

            return obj.State switch
            {
                ObjectState.Active => revoked with { State = ObjectState.Deactivated, DeactivationDate = now },
                ObjectState.Destroyed or ObjectState.DestroyedCompromised => throw new GatewayException(GatewayError.ObjectDestroyed, new LocalizedMessage(c => CoreMessages.ObjectDestroyed.GetValue(c))),
                _ => throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.RevokeRequiresActive.GetValue(c))),
            };
        }

        return RunAsync(OpRevoke, principal, () =>
        {
            GatewayNamespace ns = Open(principal, GatewayPermissions.Lifecycle, OpRevoke);
            if (revocation.Message is { Length: > 1024 })
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.RevocationMessageTooLong.GetValue(c)));
            }

            return ChangeAsync(principal, ns, id, OpRevoke, Revoke, cancellationToken);
        });
    }

    /// <summary>
    /// Destroys an object (KMIP Destroy). Material access is refused at once; the material record is tagged as destroyed
    /// and handed to the backend for deletion according to the namespace's <see cref="DestroyPolicy"/>.
    /// </summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The updated metadata (a tombstone).</returns>
    /// <exception cref="GatewayException">
    /// <see cref="GatewayError.PermissionDenied"/> without the Destroy permission or when the namespace does not allow
    /// destruction; <see cref="GatewayError.WrongState"/> for an Active object.
    /// </exception>
    public Task<ManagedObject> DestroyAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return RunAsync(OpDestroy, principal, () => DestroyCoreAsync(principal, id, cancellationToken));
    }

    private async Task<ManagedObject> DestroyCoreAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = Open(principal, GatewayPermissions.Destroy, OpDestroy);
        if (!ns.Options.AllowDestroy)
        {
            throw new GatewayException(GatewayError.PermissionDenied, new LocalizedMessage(c => CoreMessages.DestructionNotAllowed.GetValue(c)));
        }

        DestroyPolicy policy = ns.Options.DestroyPolicy;
        ManagedObject Destroy(ManagedObject obj, DateTimeOffset now) => obj.State switch
        {
            ObjectState.PreActive or ObjectState.Deactivated => Tombstone(obj, ObjectState.Destroyed, now, policy),
            ObjectState.Compromised => Tombstone(obj, ObjectState.DestroyedCompromised, now, policy),
            ObjectState.Active => throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.DestroyActiveObject.GetValue(c))),
            _ => throw new GatewayException(GatewayError.ObjectDestroyed, new LocalizedMessage(c => CoreMessages.ObjectAlreadyDestroyed.GetValue(c))),
        };

        ManagedObject destroyed = await ChangeAsync(principal, ns, id, OpDestroy, Destroy, cancellationToken).ConfigureAwait(false);
        logger.LogObjectDestroyPolicy(destroyed.Uid, ns.Id.Value, policy.Mode, policy.Days, Timestamp(destroyed.MaterialDeletionDate));
        if (destroyed.MaterialRecordId is { } cachedRecord)
        {
            plaintextCache?.Remove(ns.Id, cachedRecord); // zero a cached copy now rather than at expiry
        }

        // Tag (and, if due, delete) the material now; the reconciler retries whatever fails here.
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        try
        {
            (ManagedObject? current, ETag tag) = await ReadObjectAsync(ns, nsKeys, destroyed.Uid, cancellationToken).ConfigureAwait(false);
            if (current is not null)
            {
                destroyed = await AdvanceDestroyedAsync(ns, nsKeys, current, tag, time.GetUtcNow(), cancellationToken).ConfigureAwait(false) ?? current;
            }
        }
        catch (StorageUnavailableException)
        {
            logger.LogMaterialRetirementDeferred(destroyed.Uid, ns.Id.Value);
        }
        catch (StorageConflictException ex)
        {
            // The object is destroyed; the backend refused a step of the material's retirement. Reporting the Destroy
            // as failed would be wrong; the reconciler retries.
            LogRetirementRefused(ns, destroyed.Uid, ex);
        }

        return destroyed;
    }

    /// <summary>
    /// Changes client-modifiable attributes of an object. <paramref name="change"/> may run more than once (on a
    /// concurrent modification) and must be free of side effects. New names are claimed in the name index.
    /// </summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="change">Returns the changed object. Only names, groups, protocol attributes and (with the Lifecycle permission) the Activation and Deactivation Dates may differ; the state follows the dates.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The updated metadata.</returns>
    public Task<ManagedObject> UpdateAttributesAsync(
        GatewayPrincipal principal, string id, Func<ManagedObject, ManagedObject> change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(change);
        return RunAsync(OpUpdateAttributes, principal, () => UpdateAttributesCoreAsync(principal, id, change, cancellationToken));
    }

    private async Task<ManagedObject> UpdateAttributesCoreAsync(
        GatewayPrincipal principal, string id, Func<ManagedObject, ManagedObject> change, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = Open(principal, GatewayPermissions.ModifyAttributes, OpUpdateAttributes);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);

        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (ManagedObject? obj, ETag tag) = await ReadObjectAsync(ns, nsKeys, id, cancellationToken).ConfigureAwait(false);
            if (obj is not { Status: ObjectStatus.Committed })
            {
                throw new GatewayException(GatewayError.ObjectNotFound, new LocalizedMessage(c => CoreMessages.ObjectNotFound.GetValue(c)));
            }

            if (obj.State is ObjectState.Destroyed or ObjectState.DestroyedCompromised)
            {
                throw new GatewayException(GatewayError.ObjectDestroyed, new LocalizedMessage(c => CoreMessages.DestroyedObjectAttributesUnchangeable.GetValue(c)));
            }

            DateTimeOffset now = time.GetUtcNow();
            obj = obj.WithEffectiveState(now);
            ManagedObject changed = change(obj);
            if (changed.State != obj.State)
            {
                throw new InvalidOperationException(CoreMessages.AttributeChangeSetsState.CurrentValue);
            }

            bool datesChanged = changed.ActivationDate != obj.ActivationDate || changed.DeactivationDate != obj.DeactivationDate;
            if (datesChanged)
            {
                CheckDateChange(principal, obj, changed);
                changed = changed.WithEffectiveState(now);
            }

            if (!string.Equals(changed.Uid, obj.Uid, StringComparison.Ordinal) || changed.Kind != obj.Kind
                || changed.Status != obj.Status || !string.Equals(changed.MaterialRecordId, obj.MaterialRecordId, StringComparison.Ordinal)
                || !string.Equals(changed.MaterialMac, obj.MaterialMac, StringComparison.Ordinal)
                || !string.Equals(changed.Algorithm, obj.Algorithm, StringComparison.Ordinal) || changed.LengthBits != obj.LengthBits
                || changed.UsageMask != obj.UsageMask)
            {
                throw new InvalidOperationException(CoreMessages.AttributeChangeOutOfScope.CurrentValue);
            }

            ValidateNames(ns, obj, changed);
            logger.LogObjectAttributesChanging(
                obj.Uid, ns.Id.Value, changed.Names.Count, changed.Names.Count(n => IndexOf(obj.Names, n) < 0), changed.Groups.Count, datesChanged);
            List<int> generations = [];
            List<(string Name, int Generation)> claims = [];
            for (int i = 0; i < changed.Names.Count; i++)
            {
                int existing = IndexOf(obj.Names, changed.Names[i]);
                if (existing >= 0 && existing < obj.NameGenerations.Count)
                {
                    generations.Add(obj.NameGenerations[existing]);
                    continue;
                }

                int generation = await ClaimNameAsync(ns, nsKeys, changed.Names[i], obj.Uid, now, cancellationToken).ConfigureAwait(false);
                generations.Add(generation);
                claims.Add((changed.Names[i], generation));
            }

            ManagedObject updated = changed with { Revision = obj.Revision + 1, LastChange = now, NameGenerations = generations };
            MetaKey key = ObjectKey(ns, obj.Uid);
            if (await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, updated), tag, cancellationToken).ConfigureAwait(false) is { } newTag)
            {
                // The document now shows the new names: look again for another holder that claimed concurrently. Not
                // cancellable: a client that went away between the write and the look could leave a name held twice.
                try
                {
                    foreach ((string name, int generation) in claims)
                    {
                        await EnsureSoleHolderAsync(ns, nsKeys, name, obj.Uid, generation, now, CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch (GatewayException ex) when (ex.Error == GatewayError.DuplicateName)
                {
                    // Not cancellable: a client that went away must not leave the claimed names behind.
                    await WithdrawNamesAsync(ns, nsKeys, obj, updated, newTag, [.. claims.Select(c => c.Name)], CancellationToken.None).ConfigureAwait(false);
                    throw;
                }

                if (updated.State != obj.State)
                {
                    logger.LogObjectStateTransition(obj.Uid, ns.Id.Value, OpUpdateAttributes, obj.State, updated.State, updated.Revision);
                }

                logger.LogObjectChanged(obj.Uid, ns.Id.Value, "update attributes", principal.Id); // fixed text: operation name in the log, like "activate" and "revoke"
                return updated;
            }

            logger.LogObjectCasRetry(obj.Uid, OpUpdateAttributes, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.ObjectModifiedConcurrently.GetValue(c)));
    }

    /// <summary>
    /// Tags the material of destroyed objects as destroyed and requests backend deletion when the destroy policy says
    /// so. Idempotent; safe to run from several instances.
    /// </summary>
    /// <param name="namespaceId">The namespace.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The number of objects whose material state advanced.</returns>
    public async Task<int> RetireDestroyedMaterialAsync(NamespaceId namespaceId, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = registry.GetNamespace(namespaceId);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = time.GetUtcNow();
        List<MetaEntry> pending = [];
        foreach (ObjectState state in (ObjectState[])[ObjectState.Destroyed, ObjectState.DestroyedCompromised])
        {
            string? after = null;
            while (true)
            {
                int count = 0;
                await foreach (MetaEntry entry in ns.Metadata.QueryAsync(
                    new MetaPartition(ns.Id),
                    new MetaFilter(MetadataLayout.ObjectPrefix, new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["status"] = nameof(ObjectStatus.Committed),
                        ["state"] = state.ToString(),
                        ["retired"] = "0",
                    }),
                    new MetaPage(after, QueryPageSize),
                    cancellationToken).ConfigureAwait(false))
                {
                    count++;
                    after = entry.Key.Key;
                    pending.Add(entry);
                }

                if (count < QueryPageSize)
                {
                    break;
                }
            }
        }

        int advanced = 0;
        foreach (MetaEntry entry in pending)
        {
            // One failing object (a corrupt document, a record the backend refuses to change) must not stop the
            // retirement of the others; it is retried on the next pass.
            ManagedObject obj;
            try
            {
                obj = SignedDocuments.Verify<ManagedObject>(nsKeys, entry.Key, entry.Document.Body);
            }
            catch (GatewayException ex) when (ex.Error == GatewayError.IntegrityFailure)
            {
                logger.LogObjectReconcileSkippedInvalid(entry.Key.Key, ns.Id.Value);
                continue;
            }

            try
            {
                if (await AdvanceDestroyedAsync(ns, nsKeys, obj, entry.ETag, now, cancellationToken).ConfigureAwait(false) is not null)
                {
                    advanced++;
                    refusedRetirements.TryRemove(RetirementKey(ns, obj.Uid), out _);
                }
            }
            catch (StorageUnavailableException)
            {
                logger.LogMaterialRetirementDeferred(obj.Uid, ns.Id.Value);
            }
            catch (StorageConflictException ex)
            {
                LogRetirementRefused(ns, obj.Uid, ex);
            }
        }

        logger.LogObjectRetirementPass(ns.Id.Value, pending.Count, advanced);
        return advanced;
    }

    /// <summary>
    /// Logs a refused step of a destroyed object's material retirement: as a warning the first time for the object in
    /// this process, at Debug on the following reconciler passes, so that a backend that keeps refusing does not fill
    /// the log.
    /// </summary>
    private void LogRetirementRefused(GatewayNamespace ns, string uid, StorageConflictException ex)
    {
        if (refusedRetirements.Count >= MaxRefusedRetirementsTracked)
        {
            refusedRetirements.Clear();
        }

        if (refusedRetirements.TryAdd(RetirementKey(ns, uid), 0))
        {
            logger.LogMaterialRetirementRefused(uid, ns.Id.Value, ex.Reason.ToString());
        }
        else
        {
            logger.LogMaterialRetirementStillRefused(uid, ns.Id.Value, ex.Reason.ToString());
        }
    }

    private static string RetirementKey(GatewayNamespace ns, string uid) => ns.Id.Value + "/" + uid;

    private static ManagedObject Tombstone(ManagedObject obj, ObjectState state, DateTimeOffset now, DestroyPolicy policy) => obj with
    {
        State = state,
        DestroyDate = now,
        MaterialDeletionDate = policy.Mode == DestroyMode.Grace ? now.AddDays(policy.Days) : now,
    };

    /// <summary>
    /// Moves the material of a destroyed object one step further: tag it, then (when due) request deletion.
    /// Returns the new metadata, or <see langword="null"/> if nothing changed.
    /// </summary>
    private async Task<ManagedObject?> AdvanceDestroyedAsync(
        GatewayNamespace ns, NamespaceKeys nsKeys, ManagedObject obj, ETag tag, DateTimeOffset now, CancellationToken ct)
    {
        if (obj.State is not (ObjectState.Destroyed or ObjectState.DestroyedCompromised) || obj.MaterialDeletionRequested
            || !MaterialRecordId.TryParse(obj.MaterialRecordId, out MaterialRecordId recordId))
        {
            return null;
        }

        MaterialPartition partition = new(ns.Id);
        ManagedObject next = obj;
        if (!obj.MaterialDestroyTagged)
        {
            await ns.Material.MarkDestroyedAsync(partition, recordId, ct).ConfigureAwait(false);
            next = next with { MaterialDestroyTagged = true };
            logger.LogObjectMaterialTagged(recordId.Value, obj.Uid);
        }

        if (obj.MaterialDeletionDate is { } due && due <= now)
        {
            DestroyPolicy policy = ns.Options.DestroyPolicy;
            DeletionMode mode = policy.Mode == DestroyMode.Purge ? DeletionMode.Purge : DeletionMode.Window(policy.BackendRecoveryDays);
            DateTimeOffset? recoverable;
            try
            {
                recoverable = await ns.Material.ScheduleDeletionAsync(partition, recordId, mode, ct).ConfigureAwait(false);
                logger.LogObjectMaterialDeletionRequested(recordId.Value, obj.Uid, mode.Kind, mode.WindowDays, Timestamp(recoverable));
            }
            catch (StorageConflictException ex) when (ex.Reason != StorageConflictReason.Refused)
            {
                recoverable = null; // already gone
                logger.LogObjectMaterialAlreadyGone(recordId.Value, obj.Uid);
            }

            next = next with { MaterialDeletionRequested = true, MaterialRecoverableUntil = recoverable };
        }
        else
        {
            logger.LogObjectMaterialDeletionNotDue(recordId.Value, obj.Uid, Timestamp(obj.MaterialDeletionDate));
        }

        if (ReferenceEquals(next, obj))
        {
            return null;
        }

        next = next with { Revision = obj.Revision + 1 };
        MetaKey key = ObjectKey(ns, obj.Uid);
        return await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, next), tag, ct).ConfigureAwait(false) is null ? null : next;
    }

    private async Task<ManagedObject> ChangeAsync(
        GatewayPrincipal principal, GatewayNamespace ns, string id, string action, Func<ManagedObject, DateTimeOffset, ManagedObject> transition, CancellationToken ct)
    {
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, ct).ConfigureAwait(false);
        for (int attempt = 0; attempt < MaxCasAttempts; attempt++)
        {
            (ManagedObject? obj, ETag tag) = await ReadObjectAsync(ns, nsKeys, id, ct).ConfigureAwait(false);
            if (obj is not { Status: ObjectStatus.Committed })
            {
                throw new GatewayException(GatewayError.ObjectNotFound, new LocalizedMessage(c => CoreMessages.ObjectNotFound.GetValue(c)));
            }

            DateTimeOffset now = time.GetUtcNow();
            ManagedObject current = obj.WithEffectiveState(now);
            ManagedObject changed = transition(current, now) with { Revision = obj.Revision + 1, LastChange = now };
            MetaKey key = ObjectKey(ns, obj.Uid);
            if (await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, changed), tag, ct).ConfigureAwait(false) is not null)
            {
                logger.LogObjectStateTransition(obj.Uid, ns.Id.Value, action, current.State, changed.State, changed.Revision);
                logger.LogObjectChanged(obj.Uid, ns.Id.Value, action, principal.Id);
                return changed;
            }

            logger.LogObjectCasRetry(obj.Uid, action, attempt + 1);
        }

        throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.ObjectModifiedConcurrently.GetValue(c)));
    }

    /// <summary>
    /// Activation and Deactivation Dates may change only while they can still take effect (KMIP 1.4 §3.24, §3.27):
    /// the Activation Date while Pre-Active, the Deactivation Date while Pre-Active or Active. Changing them is a
    /// lifecycle action and needs the Lifecycle permission.
    /// </summary>
    private void CheckDateChange(GatewayPrincipal principal, ManagedObject current, ManagedObject changed)
    {
        Demand(principal, GatewayPermissions.Lifecycle, OpUpdateAttributes);
        if (changed.ActivationDate != current.ActivationDate && current.State != ObjectState.PreActive)
        {
            throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.ActivationDateRequiresPreActive.GetValue(c)));
        }

        if (changed.DeactivationDate != current.DeactivationDate && current.State is not (ObjectState.PreActive or ObjectState.Active))
        {
            throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.DeactivationDateRequiresPreActiveOrActive.GetValue(c)));
        }

        // A Deactivation Date earlier than the Activation Date is allowed: it deactivates at once. Some clients
        // (for example SecureBlackbox's KMIPClient when removing a key) set "now minus one minute" on a key that may have
        // been activated seconds earlier.
    }

    private static void ValidateNames(GatewayNamespace ns, ManagedObject current, ManagedObject obj)
    {
        if (obj.Names.Count > ns.Options.MaxNamesPerObject)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TooManyNames.GetValue(c)));
        }

        if (obj.Names.Distinct(StringComparer.Ordinal).Count() != obj.Names.Count)
        {
            throw new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.ObjectAlreadyHasName.GetValue(c)));
        }

        // An object stored before the limit existed may hold more groups: it can lose groups, but gain none, while it
        // is above the limit.
        if (obj.Groups.Count > ns.Options.MaxGroupsPerObject
            && (obj.Groups.Count > current.Groups.Count || obj.Groups.Except(current.Groups, StringComparer.Ordinal).Any()))
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TooManyGroups.Filled(c, ns.Options.MaxGroupsPerObject)));
        }

        foreach (string name in obj.Names.Concat(obj.Groups))
        {
            if (name.Length == 0 || name.Length > ns.Options.MaxNameLength)
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.NameOrGroupInvalid.GetValue(c)));
            }
        }
    }

    private static string Timestamp(DateTimeOffset? value)
        => value?.ToString("O", System.Globalization.CultureInfo.InvariantCulture) ?? "-";

    private static int IndexOf(IReadOnlyList<string> list, string value)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i], value, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }
}
