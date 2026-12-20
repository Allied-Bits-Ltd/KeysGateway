using System.Globalization;
using System.Security.Cryptography;

using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Private helpers are ordered by the flow they implement rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Core.Objects;

/// <summary>
/// The protocol-neutral managed-object service used by the KMIP and Vault modules.
/// </summary>
/// <remarks>
/// <para>Objects are split into an immutable, envelope-encrypted material record (any <see cref="IMaterialStore"/>) and a
/// MAC-protected metadata document in an <see cref="IMetadataStore"/> that provides create-if-absent and
/// compare-and-swap. Names are claimed through create-if-absent index entries with generations, so two gateway
/// instances can never register the same name.</para>
/// <para>Register: Provisional document → claim names → store material → compare-and-swap to Committed.
/// Interrupted registrations stay Provisional and are abandoned after <see cref="NamespaceOptions.ProvisionalTimeout"/>.</para>
/// </remarks>
public sealed partial class ManagedObjectService : IDisposable
{
    private const int MaxGenerations = 10000;
    private const int QueryPageSize = 500;
    private const string OpRegister = "register";
    private const string OpCreate = "create";
    private const string OpLocate = "locate";
    private const string OpGetMetadata = "get-attributes";
    private const string OpGet = "get";
    private const string DecisionRefused = "refused";
    private const string AbandonDuplicateName = "duplicate-name";
    private const string AbandonTooLarge = "too-large";

    // The smallest recovery window for the material of abandoned registrations, whatever the destroy policy asks for:
    // a rolled-back Provisional document must not make a committed key unrecoverable at once.
    private const int MinAbandonedRecoveryDays = 7;
    private const string AbandonTimeout = "timeout";
    private const string TakeOverAbandoned = "abandoned";
    private const string TakeOverMissing = "missing";

    // Algorithm names (KMIP Cryptographic Algorithm) of key pairs, which a Symmetric Key cannot have.
    private static readonly HashSet<string> AsymmetricAlgorithms = new(["RSA", "DSA", "ECDSA", "DH", "ECDH", "ECMQV", "EC", "SM2", "GOSTR34102012"], StringComparer.OrdinalIgnoreCase); // fixed text: KMIP enumeration names

    private readonly INamespaceRegistry registry;
    private readonly TimeProvider time;
    private readonly ILogger<ManagedObjectService> logger;
    private readonly NamespaceKeyring keyring;
    private readonly PlaintextCache? plaintextCache;

    /// <summary>Initializes a new instance of the <see cref="ManagedObjectService"/> class.</summary>
    /// <param name="registry">The namespace registry.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger. Material and secrets are never logged.</param>
    /// <param name="plaintextCache">The optional plaintext cache, or <see langword="null"/>.</param>
    public ManagedObjectService(INamespaceRegistry registry, TimeProvider time, ILogger<ManagedObjectService> logger, PlaintextCache? plaintextCache = null)
    {
        this.registry = registry;
        this.time = time;
        this.logger = logger;
        this.plaintextCache = plaintextCache;
        keyring = new NamespaceKeyring(time, logger);
    }

    /// <summary>Registers client-supplied material.</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The new object's metadata.</returns>
    public Task<ManagedObject> RegisterAsync(GatewayPrincipal principal, RegisterRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(request);
        return RunAsync(OpRegister, principal, () => RegisterCoreAsync(principal, request, OpRegister, cancellationToken));
    }

    private async Task<ManagedObject> RegisterCoreAsync(GatewayPrincipal principal, RegisterRequest request, string operation, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = Open(principal, GatewayPermissions.Create, operation);
        Validate(ns, request);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);

        DateTimeOffset now = time.GetUtcNow();
        ObjectId uid = ObjectId.New();
        MaterialRecordId recordId = MaterialRecordId.New();
        ObjectState initialState = request.ActivationDate is { } activation && activation <= now ? ObjectState.Active : ObjectState.PreActive;
        MetaKey objKey = ObjectKey(ns, uid.Value);

        ManagedObject provisional = new()
        {
            Revision = 1,
            Uid = uid.Value,
            Kind = request.Kind,
            Status = ObjectStatus.Provisional,
            State = initialState,
            Algorithm = request.Algorithm,
            LengthBits = request.LengthBits,
            UsageMask = request.UsageMask,
            Names = [.. request.Names],
            Groups = [.. request.Groups],
            Created = now,
            LastChange = now,
            ActivationDate = request.ActivationDate,
            MaterialRecordId = recordId.Value,
            MaterialLength = request.Material.Length,
            ProtocolAttributes = new Dictionary<string, string>(request.ProtocolAttributes, StringComparer.Ordinal),
        };
        logger.LogObjectRegistering(uid.Value, request.Kind, ns.Id.Value, initialState, request.Names.Count, request.Groups.Count, recordId.Value, request.Material.Length);

        ETag? tag = await ns.Metadata.TryInsertAsync(objKey, Document(nsKeys, objKey, provisional), cancellationToken).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.IdentifierCollision.GetValue(c)));

        // Claim every name; on a duplicate, abandon this registration. After each claim, look again for another holder:
        // one that claimed concurrently may have been missed by the claim's own walk.
        List<int> generations = [];
        try
        {
            foreach (string name in request.Names)
            {
                int generation = await ClaimNameAsync(ns, nsKeys, name, uid.Value, now, cancellationToken).ConfigureAwait(false);
                generations.Add(generation);
                await EnsureSoleHolderAsync(ns, nsKeys, name, uid.Value, generation, now, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (GatewayException ex) when (ex.Error is GatewayError.DuplicateName or GatewayError.Conflict)
        {
            await TryAbandonAsync(ns, nsKeys, objKey, provisional, tag.Value, now, AbandonDuplicateName, cancellationToken).ConfigureAwait(false);
            throw;
        }

        // Store the material, then commit.
        EnvelopeHeader header = Header(ns, provisional, recordId.Value);
        SealedDescriptor descriptor = new()
        {
            Created = now,
            InitialState = initialState,
            Names = provisional.Names,
            Groups = provisional.Groups,
            LengthBits = request.LengthBits,
            UsageMask = request.UsageMask,
        };
        ProtectedRecord record = await EnvelopeRecord.ProtectAsync(header, descriptor, request.Material.Memory, ns.Protector, logger, cancellationToken).ConfigureAwait(false);
        if (record.Payload.Length > ns.Material.Capabilities.MaxRecordSize)
        {
            await TryAbandonAsync(ns, nsKeys, objKey, provisional, tag.Value, now, AbandonTooLarge, cancellationToken).ConfigureAwait(false);
            throw new GatewayException(GatewayError.TooLarge, new LocalizedMessage(c => CoreMessages.MaterialTooLarge.GetValue(c)));
        }

        await ns.Material.PutAsync(new MaterialPartition(ns.Id), recordId, record, cancellationToken).ConfigureAwait(false);

        ManagedObject committed = provisional with
        {
            Revision = 2,
            Status = ObjectStatus.Committed,
            NameGenerations = generations,
            MaterialMac = Convert.ToBase64String(MaterialMac(nsKeys, uid.Value, request.Material.Span)),
        };
        if (await ns.Metadata.TryReplaceAsync(objKey, Document(nsKeys, objKey, committed), tag.Value, cancellationToken).ConfigureAwait(false) is null)
        {
            // Only the reconciler (or a later registration claiming a name) may change a Provisional document; it marks
            // it abandoned after the timeout. The material stored above then belongs to no object: purge it.
            await PurgeAbandonedMaterialAsync(ns, provisional, cancellationToken).ConfigureAwait(false);
            throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.RegistrationInterrupted.GetValue(c)));
        }

        logger.LogObjectCommitted(uid.Value, ns.Id.Value, committed.Revision);
        logger.LogObjectRegistered(uid.Value, request.Kind, ns.Id.Value, principal.Id);
        return committed;
    }

    /// <summary>Locates objects.</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="query">The query.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The matching identifiers.</returns>
    public Task<LocateResult> LocateAsync(GatewayPrincipal principal, LocateQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(query);
        return RunAsync(OpLocate, principal, () => LocateCoreAsync(principal, query, cancellationToken));
    }

    private async Task<LocateResult> LocateCoreAsync(GatewayPrincipal principal, LocateQuery query, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = Open(principal, GatewayPermissions.Locate, OpLocate);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);

        List<ManagedObject> candidates = [];
        if (query.Name is not null)
        {
            string hash = MetadataLayout.NameHash(nsKeys, query.Name);
            for (int g = 1; g <= MaxGenerations; g++)
            {
                MetaKey indexKey = NameKey(ns, hash, g);
                MetaEntry? entry = await ns.Metadata.GetAsync(indexKey, cancellationToken).ConfigureAwait(false);
                if (entry is null)
                {
                    break;
                }

                NameIndexEntry index = SignedDocuments.Verify<NameIndexEntry>(nsKeys, indexKey, entry.Document.Body);
                (ManagedObject? obj, _) = await ReadObjectAsync(ns, nsKeys, index.Uid, cancellationToken).ConfigureAwait(false);
                if (obj is { Status: ObjectStatus.Committed } && obj.Names.Contains(query.Name, StringComparer.Ordinal))
                {
                    candidates.Add(obj);
                }
            }
        }
        else
        {
            Dictionary<string, string> filter = new(StringComparer.Ordinal) { ["status"] = nameof(ObjectStatus.Committed) };
            if (query.Kind is { } kind)
            {
                filter["kind"] = kind.ToString();
            }

            // The State filter is applied after the date-driven state is computed (see Matches), not on the index.
            if (query.Group is not null)
            {
                filter["grp." + MetadataLayout.GroupHash(nsKeys, query.Group)] = "1";
            }

            string? after = null;
            while (true)
            {
                int count = 0;
                await foreach (MetaEntry entry in ns.Metadata.QueryAsync(
                    new MetaPartition(ns.Id), new MetaFilter(MetadataLayout.ObjectPrefix, filter), new MetaPage(after, QueryPageSize), cancellationToken).ConfigureAwait(false))
                {
                    count++;
                    after = entry.Key.Key;
                    candidates.Add(SignedDocuments.Verify<ManagedObject>(nsKeys, entry.Key, entry.Document.Body));
                }

                if (count < QueryPageSize)
                {
                    break;
                }
            }
        }

        List<ObjectId> matches = [];
        DateTimeOffset now = time.GetUtcNow();
        foreach (ManagedObject obj in candidates.DistinctBy(o => o.Uid, StringComparer.Ordinal).OrderBy(o => o.Uid, StringComparer.Ordinal).Select(o => o.WithEffectiveState(now)))
        {
            if (Matches(obj, query) && ObjectId.TryParse(obj.Uid, out ObjectId id))
            {
                matches.Add(id);
            }
        }

        int limit = Math.Min(query.MaxItems ?? ns.Options.MaxLocateResults, ns.Options.MaxLocateResults);
        List<ObjectId> page = [.. matches.Skip(Math.Max(0, query.Offset)).Take(Math.Max(0, limit))];
        logger.LogObjectLocated(principal.Id, ns.Id.Value, query.Name is null ? "index" : "name", candidates.Count, matches.Count, page.Count);
        return new LocateResult(page, matches.Count);
    }

    /// <summary>Returns the metadata of an object.</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The metadata.</returns>
    public Task<ManagedObject> GetMetadataAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return RunAsync(OpGetMetadata, principal, async () =>
        {
            GatewayNamespace ns = Open(principal, GatewayPermissions.ReadMetadata, OpGetMetadata);
            NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
            return (await ReadCommittedAsync(ns, nsKeys, id, cancellationToken).ConfigureAwait(false)).WithEffectiveState(time.GetUtcNow());
        });
    }

    /// <summary>Returns an object with its plaintext material.</summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="id">The object identifier.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The object and material; the caller must dispose it.</returns>
    public Task<ManagedObjectWithMaterial> GetAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return RunAsync(OpGet, principal, () => GetCoreAsync(principal, id, cancellationToken));
    }

    private async Task<ManagedObjectWithMaterial> GetCoreAsync(GatewayPrincipal principal, string id, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = Open(principal, GatewayPermissions.Read, OpGet);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        ManagedObject obj = (await ReadCommittedAsync(ns, nsKeys, id, cancellationToken).ConfigureAwait(false)).WithEffectiveState(time.GetUtcNow());

        switch (obj.State)
        {
            case ObjectState.PreActive:
            case ObjectState.Active:
                break;
            case ObjectState.Deactivated:
            case ObjectState.Compromised:
                if (!ns.Options.AllowGetWhenDeactivated)
                {
                    logger.LogObjectRetrievalDecision(obj.Uid, ns.Id.Value, obj.State, DecisionRefused);
                    throw new GatewayException(GatewayError.WrongState, new LocalizedMessage(c => CoreMessages.RetrievalNotPermitted.GetValue(c)));
                }

                break;
            default:
                logger.LogObjectRetrievalDecision(obj.Uid, ns.Id.Value, obj.State, DecisionRefused);
                throw new GatewayException(GatewayError.ObjectDestroyed, new LocalizedMessage(c => CoreMessages.ObjectDestroyed.GetValue(c)));
        }

        logger.LogObjectRetrievalDecision(obj.Uid, ns.Id.Value, obj.State, "allowed");
        if (!MaterialRecordId.TryParse(obj.MaterialRecordId, out MaterialRecordId recordId) || obj.MaterialMac is null)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.ObjectMetadataInconsistent.GetValue(c)));
        }

        // The cached copy (off by default) is checked against the freshly read metadata like a decrypted one.
        if (plaintextCache?.TryGet(ns.Id, recordId.Value) is { } cached)
        {
            if (CryptographicOperations.FixedTimeEquals(MaterialMac(nsKeys, obj.Uid, cached.Span), Convert.FromBase64String(obj.MaterialMac)))
            {
                logger.LogObjectPlaintextCacheHit(obj.Uid);
                logger.LogObjectMaterialRead(obj.Uid, ns.Id.Value, principal.Id);
                return new ManagedObjectWithMaterial(obj, cached);
            }

            cached.Dispose();
            plaintextCache.Remove(ns.Id, recordId.Value);
            logger.LogObjectPlaintextCacheStale(obj.Uid);
        }

        if (plaintextCache is not null)
        {
            logger.LogObjectPlaintextCacheMiss(obj.Uid, recordId.Value);
        }

        long cacheGeneration = plaintextCache?.Generation ?? 0;
        ProtectedRecord record = await ns.Material.GetAsync(new MaterialPartition(ns.Id), recordId, cancellationToken).ConfigureAwait(false)
            ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.ObjectMaterialMissing.GetValue(c)));
        (_, KeyMaterial material) = await EnvelopeRecord.UnprotectAsync(record, Header(ns, obj, recordId.Value), ns.Protector, logger, cancellationToken).ConfigureAwait(false);
        if (!CryptographicOperations.FixedTimeEquals(MaterialMac(nsKeys, obj.Uid, material.Span), Convert.FromBase64String(obj.MaterialMac)))
        {
            material.Dispose();
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.ObjectMaterialIntegrityFailed.GetValue(c)));
        }

        plaintextCache?.Put(ns.Id, recordId.Value, material.Span, cacheGeneration);

        logger.LogObjectMaterialRead(obj.Uid, ns.Id.Value, principal.Id);
        return new ManagedObjectWithMaterial(obj, material);
    }

    /// <summary>
    /// Abandons Provisional documents older than the namespace's timeout and schedules their orphaned material for purge.
    /// Idempotent; safe to run from several instances.
    /// </summary>
    /// <param name="namespaceId">The namespace.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The number of documents abandoned.</returns>
    public async Task<int> ReconcileAsync(NamespaceId namespaceId, CancellationToken cancellationToken)
    {
        GatewayNamespace ns = registry.GetNamespace(namespaceId);
        NamespaceKeys nsKeys = await keyring.GetAsync(ns, cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = time.GetUtcNow();
        List<MetaEntry> stale = [];
        string? after = null;
        while (true)
        {
            int count = 0;
            await foreach (MetaEntry entry in ns.Metadata.QueryAsync(
                new MetaPartition(ns.Id),
                new MetaFilter(MetadataLayout.ObjectPrefix, new Dictionary<string, string>(StringComparer.Ordinal) { ["status"] = nameof(ObjectStatus.Provisional) }),
                new MetaPage(after, QueryPageSize),
                cancellationToken).ConfigureAwait(false))
            {
                count++;
                after = entry.Key.Key;
                stale.Add(entry);
            }

            if (count < QueryPageSize)
            {
                break;
            }
        }

        int abandoned = 0;
        foreach (MetaEntry entry in stale)
        {
            ManagedObject obj;
            try
            {
                obj = SignedDocuments.Verify<ManagedObject>(nsKeys, entry.Key, entry.Document.Body);
            }
            catch (GatewayException ex) when (ex.Error == GatewayError.IntegrityFailure)
            {
                // One corrupt or forged document must not stop the reconciler for the rest of the namespace.
                logger.LogObjectReconcileSkippedInvalid(entry.Key.Key, ns.Id.Value);
                continue;
            }

            // The status filter ran on index rows, which the document MAC does not cover: only the verified document
            // decides. A Committed object listed as Provisional means the index was changed outside the gateway.
            if (obj.Status != ObjectStatus.Provisional)
            {
                logger.LogObjectIndexMismatch(obj.Uid, ns.Id.Value, nameof(ObjectStatus.Provisional), obj.Status.ToString());
                continue;
            }

            if (now - obj.LastChange < ns.Options.ProvisionalTimeout)
            {
                continue;
            }

            if (await TryAbandonAsync(ns, nsKeys, entry.Key, obj, entry.ETag, now, AbandonTimeout, cancellationToken).ConfigureAwait(false))
            {
                abandoned++;
                await PurgeAbandonedMaterialAsync(ns, obj, cancellationToken).ConfigureAwait(false);
            }
        }

        logger.LogObjectReconciled(ns.Id.Value, stale.Count, abandoned, (int)ns.Options.ProvisionalTimeout.TotalSeconds);
        return abandoned;
    }

    /// <inheritdoc/>
    public void Dispose() => keyring.Dispose();

    /// <summary>Runs an operation and logs a refusal (any <see cref="GatewayException"/>) with its reason.</summary>
    private async Task<T> RunAsync<T>(string operation, GatewayPrincipal principal, Func<Task<T>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch (GatewayException ex)
        {
            logger.LogObjectOperationRefused(operation, principal.Id, principal.Namespace.Value, ex.Error, ex.Message);
            throw;
        }
    }

    /// <summary>Demands permissions, logging the missing ones on refusal.</summary>
    private void Demand(GatewayPrincipal principal, GatewayPermissions required, string operation)
    {
        if ((principal.Permissions & required) != required)
        {
            logger.LogObjectPermissionMissing(operation, principal.Id, (required & ~principal.Permissions).ToString(), principal.Permissions.ToString());
        }

        principal.Demand(required);
    }

    /// <summary>Checks the permissions and resolves the principal's namespace with its backends.</summary>
    private GatewayNamespace Open(GatewayPrincipal principal, GatewayPermissions required, string operation)
    {
        Demand(principal, required, operation);
        GatewayNamespace ns = registry.GetNamespace(principal.Namespace);
        logger.LogObjectOperationStarted(
            operation, principal.Id, ns.Id.Value, ns.Protector.Capabilities.ProviderName, ns.Metadata.Capabilities.ProviderName, ns.Material.Capabilities.ProviderName);
        return ns;
    }

    private static MetaKey ObjectKey(GatewayNamespace ns, string uid) => MetadataLayout.ObjectKey(ns.Id, uid);

    private static MetaKey NameKey(GatewayNamespace ns, string hash, int generation) => MetadataLayout.NameKey(ns.Id, hash, generation);

    private static EnvelopeHeader Header(GatewayNamespace ns, ManagedObject obj, string recordId)
        => new(ns.Id.Value, obj.Uid, recordId, obj.Kind, obj.Algorithm, obj.MaterialLength);

    private static byte[] MaterialMac(NamespaceKeys keys, string uid, ReadOnlySpan<byte> material) => MetadataLayout.MaterialMac(keys, uid, material);

    private static MetaDocument Document(NamespaceKeys keys, MetaKey key, ManagedObject obj) => MetadataLayout.ObjectDocument(keys, key, obj);

    private static bool Matches(ManagedObject obj, LocateQuery query)
    {
        // Index fields are query hints outside the MAC; the verified document decides.
        if (obj.Status != ObjectStatus.Committed)
        {
            return false;
        }

        if (query.State is { } state ? obj.State != state : obj.State is ObjectState.Destroyed or ObjectState.DestroyedCompromised)
        {
            return false;
        }

        return (query.Kind is null || obj.Kind == query.Kind)
            && (query.Algorithm is null || string.Equals(obj.Algorithm, query.Algorithm, StringComparison.Ordinal))
            && (query.LengthBits is null || obj.LengthBits == query.LengthBits)
            && (query.Group is null || obj.Groups.Contains(query.Group, StringComparer.Ordinal))
            && (query.Name is null || obj.Names.Contains(query.Name, StringComparer.Ordinal));
    }

    private static void Validate(GatewayNamespace ns, RegisterRequest request)
    {
        if (request.Kind == ManagedObjectKind.None)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.ObjectKindRequired.GetValue(c)));
        }

        if (request.Material.Length == 0)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.MaterialEmpty.GetValue(c)));
        }

        if (request.Names.Count > ns.Options.MaxNamesPerObject)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TooManyNames.GetValue(c)));
        }

        if (request.Groups.Count > ns.Options.MaxGroupsPerObject)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TooManyGroups.Filled(c, ns.Options.MaxGroupsPerObject)));
        }

        if (request.Names.Distinct(StringComparer.Ordinal).Count() != request.Names.Count)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.DuplicateNamesInRequest.GetValue(c)));
        }

        foreach (string name in request.Names.Concat(request.Groups))
        {
            if (name.Length == 0 || name.Length > ns.Options.MaxNameLength)
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.NameOrGroupInvalid.GetValue(c)));
            }
        }

        if (request.LengthBits is { } bits && bits != request.Material.Length * 8 && request.Kind == ManagedObjectKind.SymmetricKey)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.CryptographicLengthMismatch.GetValue(c)));
        }

        if (request.Kind == ManagedObjectKind.SymmetricKey)
        {
            // A symmetric key must be one: AES material of 16, 24 or 32 bytes, and no asymmetric algorithm. Material
            // without an algorithm must have an AES length too (AES is the only symmetric algorithm the gateway
            // generates); otherwise one byte, or a megabyte, would be stored and later handed out as a key.
            if ((string.IsNullOrEmpty(request.Algorithm) || string.Equals(request.Algorithm, "AES", StringComparison.OrdinalIgnoreCase)) && request.Material.Length is not (16 or 24 or 32))
            {
                LocalizedMessage message = string.IsNullOrEmpty(request.Algorithm)
                    ? new LocalizedMessage(c => CoreMessages.SymmetricKeyLengthInvalid.GetValue(c))
                    : new LocalizedMessage(c => CoreMessages.AesKeyLengthInvalid.GetValue(c));
                throw new GatewayException(GatewayError.InvalidRequest, message);
            }

            if (AsymmetricAlgorithms.Contains(request.Algorithm))
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.SymmetricKeyAlgorithmInvalid.GetValue(c)));
            }
        }
    }

    /// <summary>
    /// Claims a name for an object and returns the generation of its name index entry.
    /// </summary>
    /// <remarks>
    /// <para>The generations of a name are walked from the first. An empty generation is claimed with create-if-absent.
    /// The entry of a holder that can never hold the name again (an abandoned registration, a missing document) is taken
    /// over in place with a compare-and-swap, so that abandoned registrations do not use up generations. A
    /// timed-out registration is abandoned first, so that it can no longer commit. The entries of a destroyed
    /// holder (so that Locate still finds the tombstone by name) and of an object that removed the name (it may add it
    /// again and re-use its entry) are kept; the name is then free at a later generation.</para>
    /// <para>The caller must call <see cref="EnsureSoleHolderAsync"/> once the object's document shows the name.</para>
    /// </remarks>
    private async Task<int> ClaimNameAsync(GatewayNamespace ns, NamespaceKeys nsKeys, string name, string uid, DateTimeOffset now, CancellationToken ct)
    {
        string hash = MetadataLayout.NameHash(nsKeys, name);
        int retries = 0;
        int g = 0;
        while (++g <= MaxGenerations)
        {
            MetaKey indexKey = NameKey(ns, hash, g);
            MetaDocument entryDoc = MetadataLayout.NameDocument(nsKeys, indexKey, new NameIndexEntry(uid, g));
            if (await ns.Metadata.TryInsertAsync(indexKey, entryDoc, ct).ConfigureAwait(false) is not null)
            {
                logger.LogObjectNameClaimed(uid, g);
                return g;
            }

            MetaEntry existing = await ns.Metadata.GetAsync(indexKey, ct).ConfigureAwait(false)
                ?? throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.NameIndexEntryDisappeared.GetValue(c)));
            NameIndexEntry holder = SignedDocuments.Verify<NameIndexEntry>(nsKeys, indexKey, existing.Document.Body);
            if (string.Equals(holder.Uid, uid, StringComparison.Ordinal))
            {
                // This object held the name before (removed and re-added): re-use its entry, unless another object took
                // the name at a later generation in the meantime.
                if (await FindOtherHolderAsync(ns, nsKeys, hash, name, uid, g + 1, now, ct).ConfigureAwait(false) is { } later)
                {
                    logger.LogObjectNameHeld(uid, later.Holder.Uid, later.Holder.Status, later.Holder.State, later.Generation);
                    throw new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.DuplicateName.GetValue(c)));
                }

                logger.LogObjectNameClaimed(uid, g);
                return g;
            }

            (ManagedObject? obj, ETag tag) = await ReadObjectAsync(ns, nsKeys, holder.Uid, ct).ConfigureAwait(false);
            if (obj is { Status: ObjectStatus.Committed }
                && (obj.State is ObjectState.Destroyed or ObjectState.DestroyedCompromised || !obj.Names.Contains(name, StringComparer.Ordinal)))
            {
                logger.LogObjectNameGenerationReused(uid, g, holder.Uid);
                continue; // the holder keeps its entry; the name is free at a later generation
            }

            string? takeOver = obj switch
            {
                null => TakeOverMissing,
                { Status: ObjectStatus.Abandoned } => TakeOverAbandoned,
                _ => null,
            };

            if (takeOver is null && obj is { Status: ObjectStatus.Provisional } && now - obj.LastChange >= ns.Options.ProvisionalTimeout)
            {
                if (await TryAbandonAsync(ns, nsKeys, ObjectKey(ns, obj.Uid), obj, tag, now, AbandonTimeout, ct).ConfigureAwait(false))
                {
                    await PurgeAbandonedMaterialAsync(ns, obj, ct).ConfigureAwait(false);
                }

                // Abandoned now (or changed concurrently): look at this generation again.
                g--;
                Retry(ref retries);
                continue;
            }

            if (takeOver is null)
            {
                logger.LogObjectNameHeld(uid, holder.Uid, obj!.Status, obj.State, g);
                throw new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.DuplicateName.GetValue(c)));
            }

            if (await ns.Metadata.TryReplaceAsync(indexKey, entryDoc, existing.ETag, ct).ConfigureAwait(false) is not null)
            {
                logger.LogObjectNameGenerationTakenOver(uid, g, holder.Uid, takeOver);
                return g;
            }

            // Another claimant changed the entry first: look at it again.
            g--;
            Retry(ref retries);
        }

        throw new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.NameTooManyGenerations.GetValue(c)));
    }

    /// <summary>Counts a renewed look at a name generation that changed concurrently, within a bound.</summary>
    private static void Retry(ref int retries)
    {
        if (++retries > MaxCasAttempts)
        {
            throw new GatewayException(GatewayError.Conflict, new LocalizedMessage(c => CoreMessages.ObjectModifiedConcurrently.GetValue(c)));
        }
    }

    /// <summary>
    /// Checks, after an object's claim of a name became visible (its index entry and its document both show the name),
    /// that no other object holds the name at any generation. Of two concurrent claimants, at least one sees the other
    /// here, because each writes before it looks.
    /// </summary>
    /// <exception cref="GatewayException"><see cref="GatewayError.DuplicateName"/> when another holder was found; the
    /// caller withdraws its claim.</exception>
    private async Task EnsureSoleHolderAsync(GatewayNamespace ns, NamespaceKeys nsKeys, string name, string uid, int generation, DateTimeOffset now, CancellationToken ct)
    {
        if (await FindOtherHolderAsync(ns, nsKeys, MetadataLayout.NameHash(nsKeys, name), name, uid, 1, now, ct).ConfigureAwait(false) is { } other)
        {
            logger.LogObjectNameConflictAfterClaim(uid, generation, other.Holder.Uid, ns.Id.Value);
            throw new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.DuplicateName.GetValue(c)));
        }
    }

    /// <summary>
    /// Finds another object that holds a name, or is registering with it, at generation <paramref name="from"/> or later.
    /// A timed-out registration is abandoned before it is passed over, so that it cannot commit afterwards.
    /// </summary>
    private async Task<(ManagedObject Holder, int Generation)?> FindOtherHolderAsync(
        GatewayNamespace ns, NamespaceKeys nsKeys, string hash, string name, string uid, int from, DateTimeOffset now, CancellationToken ct)
    {
        for (int g = from; g <= MaxGenerations; g++)
        {
            MetaKey key = NameKey(ns, hash, g);
            MetaEntry? entry = await ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
            if (entry is null)
            {
                return null; // generations are claimed in order, so there is none after an empty one
            }

            NameIndexEntry holder = SignedDocuments.Verify<NameIndexEntry>(nsKeys, key, entry.Document.Body);
            if (string.Equals(holder.Uid, uid, StringComparison.Ordinal))
            {
                continue;
            }

            (ManagedObject? obj, ETag tag) = await ReadObjectAsync(ns, nsKeys, holder.Uid, ct).ConfigureAwait(false);
            if (obj is null || !obj.Names.Contains(name, StringComparer.Ordinal))
            {
                continue;
            }

            if (obj is { Status: ObjectStatus.Committed, State: not (ObjectState.Destroyed or ObjectState.DestroyedCompromised) })
            {
                return (obj, g);
            }

            if (obj.Status != ObjectStatus.Provisional)
            {
                continue;
            }

            if (now - obj.LastChange < ns.Options.ProvisionalTimeout)
            {
                return (obj, g);
            }

            if (await TryAbandonAsync(ns, nsKeys, ObjectKey(ns, obj.Uid), obj, tag, now, AbandonTimeout, ct).ConfigureAwait(false))
            {
                await PurgeAbandonedMaterialAsync(ns, obj, ct).ConfigureAwait(false);
                continue;
            }

            // Changed concurrently: committed (it holds the name) or abandoned by someone else.
            (ManagedObject? again, _) = await ReadObjectAsync(ns, nsKeys, holder.Uid, ct).ConfigureAwait(false);
            if (again is { Status: ObjectStatus.Committed or ObjectStatus.Provisional })
            {
                return (again, g);
            }
        }

        return null;
    }

    /// <summary>
    /// Withdraws the names that an attribute change claimed, after another holder was found: puts back the document as
    /// it was before the change or, if it changed again since, removes those names.
    /// </summary>
    /// <remarks>
    /// Putting the document back also gives back the names the change had removed. Another object may have claimed one
    /// of them in the meantime (it was free while the changed document did not show it). After the write, each such name
    /// is looked up again, and a name another object now holds is removed from this object. Because both sides write
    /// before they look, at least one of two claimants sees the other.
    /// </remarks>
    private async Task WithdrawNamesAsync(
        GatewayNamespace ns, NamespaceKeys nsKeys, ManagedObject before, ManagedObject updated, ETag tag, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        MetaKey key = ObjectKey(ns, before.Uid);
        DateTimeOffset now = time.GetUtcNow();
        ManagedObject restored = before with { Revision = updated.Revision + 1, LastChange = now };
        if (await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, restored), tag, ct).ConfigureAwait(false) is not null)
        {
            logger.LogObjectNamesWithdrawn(before.Uid, ns.Id.Value, names.Count, "restored");
            List<string> taken = [];
            foreach (string name in before.Names.Where(n => !updated.Names.Contains(n, StringComparer.Ordinal)))
            {
                if (await FindOtherHolderAsync(ns, nsKeys, MetadataLayout.NameHash(nsKeys, name), name, before.Uid, 1, now, ct).ConfigureAwait(false) is { } other)
                {
                    logger.LogObjectRestoredNameTaken(before.Uid, ns.Id.Value, other.Holder.Uid, other.Generation);
                    taken.Add(name);
                }
            }

            if (taken.Count > 0)
            {
                await RemoveNamesAsync(ns, nsKeys, before.Uid, taken, ct).ConfigureAwait(false);
            }

            return;
        }

        await RemoveNamesAsync(ns, nsKeys, before.Uid, names, ct).ConfigureAwait(false);
    }

    /// <summary>Removes names from an object's document, retrying while the document changes concurrently.</summary>
    private async Task RemoveNamesAsync(GatewayNamespace ns, NamespaceKeys nsKeys, string uid, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        MetaKey key = ObjectKey(ns, uid);

        // More attempts than for an ordinary change: a name left behind here could be held by two objects.
        for (int attempt = 0; attempt < MaxCasAttempts * 8; attempt++)
        {
            (ManagedObject? current, ETag currentTag) = await ReadObjectAsync(ns, nsKeys, uid, ct).ConfigureAwait(false);
            if (current is not { Status: ObjectStatus.Committed })
            {
                return;
            }

            List<string> keep = [];
            List<int> generations = [];
            for (int i = 0; i < current.Names.Count; i++)
            {
                if (!names.Contains(current.Names[i], StringComparer.Ordinal))
                {
                    keep.Add(current.Names[i]);
                    generations.Add(i < current.NameGenerations.Count ? current.NameGenerations[i] : 0);
                }
            }

            if (keep.Count == current.Names.Count)
            {
                return;
            }

            ManagedObject next = current with { Revision = current.Revision + 1, LastChange = time.GetUtcNow(), Names = keep, NameGenerations = generations };
            if (await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, next), currentTag, ct).ConfigureAwait(false) is not null)
            {
                logger.LogObjectNamesWithdrawn(uid, ns.Id.Value, names.Count, "removed");
                return;
            }
        }

        logger.LogObjectNamesNotWithdrawn(uid, ns.Id.Value);
    }

    private async Task<bool> TryAbandonAsync(
        GatewayNamespace ns, NamespaceKeys nsKeys, MetaKey key, ManagedObject obj, ETag tag, DateTimeOffset now, string reason, CancellationToken ct)
    {
        if (obj.Status != ObjectStatus.Provisional)
        {
            // Only a verified Provisional document may be abandoned: abandoning purges the material.
            logger.LogObjectIndexMismatch(obj.Uid, ns.Id.Value, nameof(ObjectStatus.Provisional), obj.Status.ToString());
            return false;
        }

        ManagedObject abandoned = obj with { Revision = obj.Revision + 1, Status = ObjectStatus.Abandoned, LastChange = now };
        try
        {
            if (await ns.Metadata.TryReplaceAsync(key, Document(nsKeys, key, abandoned), tag, ct).ConfigureAwait(false) is not null)
            {
                logger.LogObjectAbandoned(obj.Uid, ns.Id.Value, reason);
                return true;
            }

            logger.LogObjectAbandonFailed(obj.Uid, ns.Id.Value, "changed-concurrently");
            return false;
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogObjectAbandonFailed(obj.Uid, ns.Id.Value, ex.GetType().Name);
            return false; // the reconciler retries later
        }
    }

    // Deletes the material of an object that was just marked abandoned (it may never have been stored). The deletion
    // keeps the backend's recovery window rather than purging: a signed Provisional document written back by someone
    // with store-write rights (a rollback, which signatures cannot detect) must not make a committed key unrecoverable.
    // The window is at least MinAbandonedRecoveryDays, also when the destroy policy asks for none.
    private async Task PurgeAbandonedMaterialAsync(GatewayNamespace ns, ManagedObject obj, CancellationToken ct)
    {
        if (!MaterialRecordId.TryParse(obj.MaterialRecordId, out MaterialRecordId recordId))
        {
            return;
        }

        try
        {
            DeletionMode mode = DeletionMode.Window(Math.Max(ns.Options.DestroyPolicy.BackendRecoveryDays, MinAbandonedRecoveryDays));
            await ns.Material.ScheduleDeletionAsync(new MaterialPartition(ns.Id), recordId, mode, ct).ConfigureAwait(false);
        }
        catch (StorageConflictException ex) when (ex.Reason == StorageConflictReason.Refused)
        {
            // The record still exists: the backend refused to delete it (for example, it is protected or replicated).
            logger.LogObjectAbandonedMaterialRefused(recordId.Value, obj.Uid, ns.Id.Value, ex.Message);
        }
        catch (StorageConflictException)
        {
            // The material was never stored or is already gone.
            logger.LogObjectMaterialAlreadyGone(recordId.Value, obj.Uid);
        }
        catch (StorageUnavailableException ex)
        {
            // Left for an operator: the object is abandoned, so the record is unreachable through the gateway.
            logger.LogObjectAbandonedMaterialNotPurged(recordId.Value, obj.Uid, ns.Id.Value, ex.GetType().Name);
        }
    }

    private static async Task<(ManagedObject? Object, ETag Tag)> ReadObjectAsync(GatewayNamespace ns, NamespaceKeys nsKeys, string uid, CancellationToken ct)
    {
        if (!ObjectId.TryParse(uid, out _))
        {
            return (null, default);
        }

        MetaKey key = ObjectKey(ns, uid);
        MetaEntry? entry = await ns.Metadata.GetAsync(key, ct).ConfigureAwait(false);
        return entry is null ? (null, default) : (SignedDocuments.Verify<ManagedObject>(nsKeys, key, entry.Document.Body), entry.ETag);
    }

    private static async Task<ManagedObject> ReadCommittedAsync(GatewayNamespace ns, NamespaceKeys nsKeys, string id, CancellationToken ct)
    {
        (ManagedObject? obj, _) = await ReadObjectAsync(ns, nsKeys, id, ct).ConfigureAwait(false);
        return obj is { Status: ObjectStatus.Committed }
            ? obj
            : throw new GatewayException(GatewayError.ObjectNotFound, new LocalizedMessage(c => CoreMessages.ObjectNotFound.GetValue(c)));
    }
}
