using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

using Amazon;
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

using KeysGateway.Backends.Aws.Translations;
using KeysGateway.Health;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Backends.Aws;

/// <summary>
/// An <see cref="IMaterialStore"/> over AWS Secrets Manager. Each material record is one secret named
/// <c>{Prefix}/{namespace}/{recordId}</c>, created once with <c>CreateSecret</c> and never updated.
/// </summary>
/// <remarks>
/// <para><b>Stored format.</b> The secret's <c>SecretBinary</c> is one format-version byte followed by the record
/// payload. <c>GetSecretValue</c> does not return tags, so the version travels with the value; it is also written to the
/// <c>kg:format</c> tag for operators. The largest accepted payload is therefore 65,535 bytes (the Secrets Manager value
/// limit, 65,536, minus the version byte). A secret without a binary value is returned with format version 0, which the
/// envelope reader rejects (fail closed).</para>
/// <para><b>Idempotent create.</b> <c>ClientRequestToken</c> is derived deterministically from the secret name, so a
/// retried <c>PutAsync</c> with the same bytes succeeds. If the name already exists, the stored value is read back:
/// identical bytes mean a retry of the same put (success); different bytes, or a secret scheduled for deletion (which
/// keeps the name reserved), raise <see cref="StorageConflictException"/>.</para>
/// <para><b>Deletion.</b> Recoverable windows are clamped to the Secrets Manager range of 7 to 30 days. While a secret
/// is scheduled for deletion it is unreadable, so <see cref="GetAsync"/> returns <see langword="null"/>.
/// <c>ForceDeleteWithoutRecovery</c> does not report missing secrets, so a purge of a missing record still returns a
/// date. Secrets Manager completes a forced deletion asynchronously, and until then <c>RestoreSecret</c> can bring the
/// secret back; a purge therefore first attaches the <see cref="PurgedStage"/> staging label, a read refuses a secret
/// with that label, and <see cref="CancelDeletionAsync"/> purges it again and returns <see langword="false"/>. This
/// needs <c>secretsmanager:UpdateSecretVersionStage</c>, as destroyed records do.</para>
/// <para><b>Destroyed records.</b> <see cref="MarkDestroyedAsync"/> sets the <c>kg:destroyed</c> tag (for listing and
/// rebuild) and attaches the <see cref="DestroyedStage"/> staging label to the record's only version, which
/// <c>GetSecretValue</c> returns; <see cref="GetAsync"/> then refuses the record. This needs
/// <c>secretsmanager:TagResource</c> and <c>secretsmanager:UpdateSecretVersionStage</c>.</para>
/// <para><b>Failures.</b> Throttling, service errors, network failures, timeouts and access-denied responses raise
/// <see cref="StorageUnavailableException"/> with a message that names only the operation and the AWS error code.
/// Every call is bounded by <see cref="AwsSecretsManagerStoreOptions.OperationTimeout"/>.</para>
/// <para><b>Consistency.</b> Secrets Manager is eventually consistent and <c>ListSecrets</c> may lag by up to five
/// minutes. <see cref="ListAsync"/> is used by the admin commands (<c>check</c>, <c>rebuild-metadata</c>) and by the
/// reconciler's leftover sweep, once after the start and then daily per namespace; a record that the listing has not
/// caught up with yet is only found by a later sweep, and a check error from the lag makes the sweep retry within an hour.</para>
/// </remarks>
public sealed class AwsSecretsManagerMaterialStore : IMaterialStore, IBackendHealthCheck, IDisposable
{
    /// <summary>The largest record payload accepted, in bytes (the 64 KiB value limit minus the format byte).</summary>
    public const int MaxRecordSize = 65536 - 1;

    /// <summary>The shortest recoverable deletion window Secrets Manager supports, in days.</summary>
    public const int MinDeletionWindowDays = 7;

    /// <summary>The longest recoverable deletion window Secrets Manager supports, in days.</summary>
    public const int MaxDeletionWindowDays = 30;

    /// <summary>The tag key that holds the namespace.</summary>
    public const string NamespaceTag = "kg:ns"; // fixed text: tag name

    /// <summary>The tag key that holds the record format version.</summary>
    public const string FormatTag = "kg:format"; // fixed text: tag name

    /// <summary>The tag key set to "true" by <see cref="MarkDestroyedAsync"/>.</summary>
    public const string DestroyedTag = "kg:destroyed"; // fixed text: tag name

    /// <summary>
    /// The staging label added to a destroyed record's version. Unlike tags, staging labels come back with
    /// GetSecretValue, so a read refuses destroyed material without an extra call.
    /// </summary>
    public const string DestroyedStage = "KG_DESTROYED";

    /// <summary>
    /// The staging label added to a record's version just before it is purged. Secrets Manager completes a forced
    /// deletion asynchronously and <c>RestoreSecret</c> can still bring the secret back meanwhile; a secret with this
    /// label is never served, and <see cref="CancelDeletionAsync"/> purges it again instead of restoring it.
    /// </summary>
    public const string PurgedStage = "KG_PURGED";

    private const string Service = "AWS Secrets Manager"; // fixed text: product name, a placeholder value
    private const int MaxPrefixLength = 256;
    private const int SdkRequestTimeoutSeconds = 3;

    private static readonly MaterialStoreCapabilities StoreCapabilities = new(
        "aws-secrets-manager",
        MaxRecordSize,
        MinDeletionWindowDays,
        MaxDeletionWindowDays,
        SupportsPurge: true,
        IsDurableReplicated: true);

    private readonly AwsSecretsManagerStoreOptions options;
    private readonly IAmazonSecretsManager client;
    private readonly bool ownsClient;
    private readonly ILogger logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsSecretsManagerMaterialStore"/> class with credentials from the
    /// AWS SDK default chain.
    /// </summary>
    /// <param name="options">The options.</param>
    public AwsSecretsManagerMaterialStore(AwsSecretsManagerStoreOptions options)
        : this(options, CreateClient(options ?? throw new ArgumentNullException(nameof(options)), credentials: null), ownsClient: true)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AwsSecretsManagerMaterialStore"/> class with explicit credentials.</summary>
    /// <param name="options">The options.</param>
    /// <param name="credentials">The credentials, for example from a custom provider.</param>
    public AwsSecretsManagerMaterialStore(AwsSecretsManagerStoreOptions options, AWSCredentials credentials)
        : this(options, CreateClient(options ?? throw new ArgumentNullException(nameof(options)), credentials ?? throw new ArgumentNullException(nameof(credentials))), ownsClient: true)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsSecretsManagerMaterialStore"/> class over an existing client,
    /// which the store does not dispose. Used for tests and custom endpoints.
    /// </summary>
    /// <param name="options">The options. <see cref="AwsSecretsManagerStoreOptions.Region"/> is informational here.</param>
    /// <param name="client">The Secrets Manager client.</param>
    public AwsSecretsManagerMaterialStore(AwsSecretsManagerStoreOptions options, IAmazonSecretsManager client)
        : this(options, client, ownsClient: false)
    {
    }

    private AwsSecretsManagerMaterialStore(AwsSecretsManagerStoreOptions options, IAmazonSecretsManager client, bool ownsClient)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(client);
        Validate(options);
        this.options = options;
        this.client = client;
        this.ownsClient = ownsClient;
        logger = options.Logger;
    }

    /// <summary>Validates a secret name prefix.</summary>
    /// <param name="prefix">The prefix.</param>
    /// <returns><see langword="true"/> if the prefix is usable.</returns>
    public static bool IsValidPrefix(string? prefix)
    {
        if (string.IsNullOrEmpty(prefix) || prefix.Length > MaxPrefixLength || prefix[0] == '/' || prefix[^1] == '/'
            || prefix.Contains("//", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in prefix)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('/' or '_' or '+' or '=' or '.' or '@' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc/>
    public MaterialStoreCapabilities Capabilities => StoreCapabilities;

    /// <inheritdoc/>
    public async Task PutAsync(MaterialPartition partition, MaterialRecordId id, ProtectedRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.FormatVersion is < 1 or > byte.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(record), record.FormatVersion, AwsMessages.SmRecordFormatVersionRange.CurrentValue);
        }

        if (record.Payload.Length > MaxRecordSize)
        {
            throw new ArgumentException(AwsMessages.SmRecordTooLarge.CurrentValue, nameof(record));
        }

        string name = SecretName(partition, id);
        byte[] stored = Encode(record);
        bool exists;
        using (MemoryStream binary = new(stored, writable: false))
        {
            CreateSecretRequest request = new()
            {
                Name = name,
                SecretBinary = binary,
                ClientRequestToken = RequestToken(name),
                // fixed text: the description stored on the secret in AWS, the same whatever the language
                Description = "KeysGateway protected material record (ciphertext only).",
                KmsKeyId = options.KmsKeyId,
                Tags =
                [
                    new Tag { Key = NamespaceTag, Value = partition.Namespace.Value },
                    new Tag { Key = FormatTag, Value = record.FormatVersion.ToString(CultureInfo.InvariantCulture) },
                ],
            };

            try
            {
                await CallAsync("CreateSecret", request, name, t => client.CreateSecretAsync(request, t), cancellationToken).ConfigureAwait(false);
                exists = false;
            }
            catch (ResourceExistsException)
            {
                exists = true;
            }
            catch (InvalidRequestException)
            {
                // The name is held by a secret scheduled for deletion (or the request is otherwise refused).
                logger.LogAwsSmPutRefused(name, "scheduled-for-deletion");
#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
                throw new StorageConflictException(AwsMessages.SmRecordScheduledForDeletion.CurrentValue);
#pragma warning restore MA0054
            }
            catch (ResourceNotFoundException ex)
            {
                logger.LogAwsSmPutRefused(name, "kms-key-missing");
                throw AwsErrors.Unavailable(AwsMessages.SmCreateResourceMissing.Filled("CreateSecret", nameof(AwsSecretsManagerStoreOptions.KmsKeyId)), ex);
            }
        }

        if (!exists)
        {
            return;
        }

        // The name exists: either a retry of this put whose first response was lost, or a genuine conflict.
        logger.LogAwsSmPutExists(name);
        byte[]? existing = await ReadStoredAsync(name, cancellationToken).ConfigureAwait(false);
        if (existing is null)
        {
            logger.LogAwsSmPutRefused(name, "unreadable");
            throw new StorageConflictException(AwsMessages.SmRecordExistsUnreadable.CurrentValue);
        }

        if (!CryptographicOperations.FixedTimeEquals(existing, stored))
        {
            logger.LogAwsSmPutRefused(name, "different-content");
            throw new StorageConflictException(AwsMessages.SmRecordAlreadyExists.CurrentValue);
        }

        logger.LogAwsSmPutRetry(name);
    }

    /// <inheritdoc/>
    public async Task<ProtectedRecord?> GetAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        byte[]? stored = await ReadStoredAsync(SecretName(partition, id), cancellationToken).ConfigureAwait(false);
        return stored is null ? null : Decode(stored);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// A window shorter than 7 days is raised to 7 and a longer one than 30 is lowered to 30 (Secrets Manager limits).
    /// Scheduling a record that is already scheduled returns <see langword="null"/> (date unknown) and leaves the
    /// existing schedule in place. Any other refusal of <c>DeleteSecret</c> (the record is not scheduled afterwards, as
    /// <c>DescribeSecret</c> shows) throws <see cref="StorageConflictException"/> with
    /// <see cref="StorageConflictReason.Refused"/>.
    /// </remarks>
    public async Task<DateTimeOffset?> ScheduleDeletionAsync(MaterialPartition partition, MaterialRecordId id, DeletionMode mode, CancellationToken cancellationToken)
    {
        DeleteSecretRequest request = mode.Kind switch
        {
            DeletionKind.Window => new DeleteSecretRequest
            {
                RecoveryWindowInDays = Math.Clamp(mode.WindowDays, MinDeletionWindowDays, MaxDeletionWindowDays),
            },
            DeletionKind.Purge => new DeleteSecretRequest { ForceDeleteWithoutRecovery = true },
            _ => throw new ArgumentException(AwsMessages.SmInvalidDeletionMode.CurrentValue, nameof(mode)),
        };
        request.SecretId = SecretName(partition, id);
        if (mode.Kind == DeletionKind.Purge)
        {
            await MarkPurgedAsync(request.SecretId, cancellationToken).ConfigureAwait(false);
        }

        try
        {
            DeleteSecretResponse response = await CallAsync("DeleteSecret", request, request.SecretId, t => client.DeleteSecretAsync(request, t), cancellationToken).ConfigureAwait(false);
            DateTimeOffset? date = AwsErrors.ToUtc(response.DeletionDate);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogAwsSmDeletionScheduled(
                    request.SecretId, mode.Kind.ToString(), (int)(request.RecoveryWindowInDays ?? 0), mode.WindowDays, date?.ToString("O", CultureInfo.InvariantCulture) ?? string.Empty);
            }

            return date;
        }
        catch (ResourceNotFoundException)
        {
            logger.LogAwsSmDeletionSkipped(request.SecretId, mode.Kind.ToString(), "not-found");
            return null;
        }
        catch (InvalidRequestException ex)
        {
            // Secrets Manager answers InvalidRequestException both for a secret already scheduled for deletion and for
            // other refusals (a replicated secret, for example): only a confirmed schedule counts as done.
            DescribeSecretRequest describe = new() { SecretId = request.SecretId };
            DescribeSecretResponse described;
            try
            {
                described = await CallAsync("DescribeSecret", describe, request.SecretId, t => client.DescribeSecretAsync(describe, t), cancellationToken).ConfigureAwait(false);
            }
            catch (ResourceNotFoundException)
            {
                logger.LogAwsSmDeletionSkipped(request.SecretId, mode.Kind.ToString(), "not-found");
                return null;
            }

#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
            if (described.DeletedDate is null)
            {
                string code = AwsErrors.SafeCode(ex);
                logger.LogAwsSmDeletionRefused(request.SecretId, mode.Kind.ToString(), code);
                throw new StorageConflictException(AwsMessages.SmDeletionRefused.Filled(code), StorageConflictReason.Refused);
            }

            logger.LogAwsSmDeletionSkipped(request.SecretId, mode.Kind.ToString(), "already-scheduled");
            if (mode.Kind == DeletionKind.Window)
            {
                return null; // already scheduled for deletion
            }

            // The secret is scheduled for deletion and stays recoverable until then: not gone.
            throw new StorageConflictException(AwsMessages.SmPurgeWhileScheduled.CurrentValue, StorageConflictReason.Refused);
#pragma warning restore MA0054
        }
    }

    /// <inheritdoc/>
    public async Task<bool> CancelDeletionAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        RestoreSecretRequest request = new() { SecretId = SecretName(partition, id) };
        try
        {
            await CallAsync("RestoreSecret", request, request.SecretId, t => client.RestoreSecretAsync(request, t), cancellationToken).ConfigureAwait(false);
        }
        catch (AmazonServiceException ex) when (ex is ResourceNotFoundException or InvalidRequestException)
        {
            logger.LogAwsSmRestoreSkipped(request.SecretId, AwsErrors.SafeCode(ex));
            return false;
        }

        // A purged secret can still be restored until Secrets Manager completes the forced deletion: purge it again.
        if (await IsMarkedPurgedAsync(request.SecretId, cancellationToken).ConfigureAwait(false))
        {
            logger.LogAwsSmRestoreRepurged(request.SecretId, PurgedStage);
            DeleteSecretRequest purge = new() { SecretId = request.SecretId, ForceDeleteWithoutRecovery = true };
            try
            {
                await CallAsync("DeleteSecret", purge, purge.SecretId, t => client.DeleteSecretAsync(purge, t), cancellationToken).ConfigureAwait(false);
            }
            catch (ResourceNotFoundException)
            {
                // Already gone.
            }

            return false;
        }

        return true;
    }

    // Before a purge: attaches PurgedStage to the record's only version, so that a copy restored before the forced
    // deletion completes is never served or kept. A missing record or one scheduled for deletion needs no mark (the
    // forced deletion then decides).
    private async Task MarkPurgedAsync(string name, CancellationToken cancellationToken)
    {
        GetSecretValueResponse current;
        GetSecretValueRequest read = new() { SecretId = name };
        try
        {
            current = await CallAsync("GetSecretValue", read, name, t => client.GetSecretValueAsync(read, t), cancellationToken).ConfigureAwait(false);
        }
        catch (AmazonServiceException ex) when (ex is ResourceNotFoundException or InvalidRequestException)
        {
            logger.LogAwsSmPurgeMarkSkipped(name, AwsErrors.SafeCode(ex));
            return;
        }

        if (current.SecretBinary is { } binary)
        {
            ZeroBuffer(binary);
        }

        if (current.VersionStages?.Contains(PurgedStage, StringComparer.Ordinal) != true)
        {
            logger.LogAwsSmStageAttached(name, PurgedStage, current.VersionId ?? string.Empty);
            UpdateSecretVersionStageRequest stage = new() { SecretId = name, VersionStage = PurgedStage, MoveToVersionId = current.VersionId };
            await CallAsync("UpdateSecretVersionStage", stage, name, t => client.UpdateSecretVersionStageAsync(stage, t), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            logger.LogAwsSmStagePresent(name, PurgedStage);
        }
    }

    private async Task<bool> IsMarkedPurgedAsync(string name, CancellationToken cancellationToken)
    {
        GetSecretValueResponse current;
        GetSecretValueRequest read = new() { SecretId = name };
        try
        {
            current = await CallAsync("GetSecretValue", read, name, t => client.GetSecretValueAsync(read, t), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is ResourceNotFoundException or InvalidRequestException)
        {
            return false;
        }

        if (current.SecretBinary is { } binary)
        {
            ZeroBuffer(binary);
        }

        return current.VersionStages?.Contains(PurgedStage, StringComparer.Ordinal) == true;
    }

    /// <inheritdoc/>
    public async Task MarkDestroyedAsync(MaterialPartition partition, MaterialRecordId id, CancellationToken cancellationToken)
    {
        TagResourceRequest request = new()
        {
            SecretId = SecretName(partition, id),
            Tags = [new Tag { Key = DestroyedTag, Value = "true" }],
        };

        try
        {
            await CallAsync("TagResource", request, request.SecretId, t => client.TagResourceAsync(request, t), cancellationToken).ConfigureAwait(false);

            // Records are written once, so the current version is the only one.
            GetSecretValueRequest read = new() { SecretId = request.SecretId };
            GetSecretValueResponse current = await CallAsync("GetSecretValue", read, request.SecretId, t => client.GetSecretValueAsync(read, t), cancellationToken).ConfigureAwait(false);
            if (current.SecretBinary is { } binary)
            {
                ZeroBuffer(binary);
            }

            if (current.VersionStages?.Contains(DestroyedStage, StringComparer.Ordinal) != true)
            {
                logger.LogAwsSmStageAttached(request.SecretId, DestroyedStage, current.VersionId ?? string.Empty);
                UpdateSecretVersionStageRequest stage = new() { SecretId = request.SecretId, VersionStage = DestroyedStage, MoveToVersionId = current.VersionId };
                await CallAsync("UpdateSecretVersionStage", stage, request.SecretId, t => client.UpdateSecretVersionStageAsync(stage, t), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                logger.LogAwsSmStagePresent(request.SecretId, DestroyedStage);
            }
        }
        catch (ResourceNotFoundException)
        {
            // Nothing to tag: the record does not exist (any more).
            logger.LogAwsSmMarkDestroyedMissing(request.SecretId);
        }
        catch (InvalidRequestException)
        {
            // Secrets Manager refuses tags on a secret scheduled for deletion. Such a record is already on its way out
            // (for example, an earlier pass scheduled it and then lost the save of its metadata), so there is nothing
            // left to mark; anything else is a real refusal.
            DescribeSecretRequest describe = new() { SecretId = request.SecretId };
            DescribeSecretResponse described = await CallAsync("DescribeSecret", describe, request.SecretId, t => client.DescribeSecretAsync(describe, t), cancellationToken).ConfigureAwait(false);
            if (described.DeletedDate is not null)
            {
                logger.LogAwsSmMarkDestroyedScheduled(request.SecretId);
                return;
            }

#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
            throw new StorageConflictException(AwsMessages.SmTagWhileScheduled.CurrentValue, StorageConflictReason.Refused);
#pragma warning restore MA0054
        }
    }

    /// <inheritdoc/>
    public async IAsyncEnumerable<MaterialRecordInfo> ListAsync(MaterialPartition partition, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        string prefix = NamespacePrefix(partition);
        string? next = null;
        do
        {
            ListSecretsRequest request = new()
            {
                Filters = [new Filter { Key = FilterNameStringType.Name, Values = [prefix] }],
                IncludePlannedDeletion = true,
                MaxResults = 100,
                NextToken = next,
            };
            ListSecretsResponse response = await CallAsync("ListSecrets", request, prefix, t => client.ListSecretsAsync(request, t), cancellationToken).ConfigureAwait(false);
            foreach (SecretListEntry entry in response.SecretList ?? [])
            {
                // The name filter is a prefix match; re-check it and skip anything that is not one of our records.
                if (entry.Name is null || !entry.Name.StartsWith(prefix, StringComparison.Ordinal)
                    || !MaterialRecordId.TryParse(entry.Name[prefix.Length..], out MaterialRecordId recordId))
                {
                    continue;
                }

                bool destroyed = entry.Tags?.Exists(tag => string.Equals(tag.Key, DestroyedTag, StringComparison.Ordinal)
                    && string.Equals(tag.Value, "true", StringComparison.Ordinal)) == true;
                yield return new MaterialRecordInfo(recordId, AwsErrors.ToUtc(entry.CreatedDate), destroyed, entry.DeletedDate is not null);
            }

            next = string.IsNullOrEmpty(response.NextToken) ? null : response.NextToken;
        }
        while (next is not null);
    }

    /// <inheritdoc/>
    public async Task<BackendHealth> CheckHealthAsync(CancellationToken cancellationToken)
    {
        string component = $"aws-secrets-manager:{options.Region}/{options.Prefix}";
        ListSecretsRequest request = new()
        {
            Filters = [new Filter { Key = FilterNameStringType.Name, Values = [options.Prefix + "/"] }],
            MaxResults = 1,
        };

        long start = Stopwatch.GetTimestamp();
        BackendHealth health;
        try
        {
            await CallAsync("ListSecrets", request, options.Prefix + "/", t => client.ListSecretsAsync(request, t), cancellationToken).ConfigureAwait(false);
            health = new BackendHealth(BackendHealthStatus.Healthy, component, []);
        }
        catch (StorageUnavailableException ex) when (AwsErrors.WasAccessDenied(ex))
        {
            // The store's safety checks cannot run without ListSecrets: fail closed, as the Azure store does.
            health = new BackendHealth(BackendHealthStatus.Unsafe, component, [ex.Message]);
        }
        catch (StorageUnavailableException ex)
        {
            health = new BackendHealth(BackendHealthStatus.Degraded, component, [ex.Message]);
        }
        catch (AmazonServiceException ex)
        {
            health = new BackendHealth(BackendHealthStatus.Degraded, component, [AwsErrors.Describe(Service, "ListSecrets", ex)]);
        }

        logger.LogAwsSmHealth(component, health.Status.ToString(), AwsErrors.ElapsedMs(start));
        return health;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (ownsClient)
        {
            client.Dispose();
        }
    }

    private static void Validate(AwsSecretsManagerStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Region))
        {
            throw new ArgumentException(AwsMessages.RegionRequired.CurrentValue, nameof(options));
        }

        if (!IsValidPrefix(options.Prefix))
        {
            throw new ArgumentException(AwsMessages.SmPrefixInvalid.Filled(MaxPrefixLength), nameof(options));
        }

        if (options.OperationTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentException(AwsMessages.OperationTimeoutNotPositive.CurrentValue, nameof(options));
        }

        if (options.MaxErrorRetry < 0)
        {
            throw new ArgumentException(AwsMessages.RetryCountNegative.CurrentValue, nameof(options));
        }
    }

    private static AmazonSecretsManagerClient CreateClient(AwsSecretsManagerStoreOptions options, AWSCredentials? credentials)
    {
        Validate(options);
        AmazonSecretsManagerConfig config = new()
        {
            // AWS_ENDPOINT_URL(_SECRETS_MANAGER) or endpoint_url in the shared config file must not redirect requests
            // that carry wrapped keys and ciphertext. Tests and emulators pass a client of their own.
            IgnoreConfiguredEndpointUrls = true,
            RegionEndpoint = RegionEndpoint.GetBySystemName(options.Region),
            Timeout = TimeSpan.FromSeconds(Math.Min(SdkRequestTimeoutSeconds, options.OperationTimeout.TotalSeconds)),
            MaxErrorRetry = options.MaxErrorRetry,
        };
        if (credentials is null)
        {
            AwsConfiguredEndpoints.ThrowIfConfigured();
            return new AmazonSecretsManagerClient(config);
        }

        return new AmazonSecretsManagerClient(credentials, config);
    }

    private static byte[] Encode(ProtectedRecord record)
    {
        byte[] stored = new byte[1 + record.Payload.Length];
        stored[0] = (byte)record.FormatVersion;
        record.Payload.Span.CopyTo(stored.AsSpan(1));
        return stored;
    }

    private static ProtectedRecord Decode(byte[] stored)
        => stored.Length == 0 ? new ProtectedRecord(0, ReadOnlyMemory<byte>.Empty) : new ProtectedRecord(stored[0], stored.AsMemory(1));

    /// <summary>Derives the idempotency token from the secret name, so a retried create carries the same token.</summary>
    private static string RequestToken(string name)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes("keysgateway/sm-create/1\n" + name), hash);
        return new Guid(hash[..16]).ToString("D");
    }

    private static void ZeroBuffer(MemoryStream stream)
    {
        if (stream.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
        {
            CryptographicOperations.ZeroMemory(segment.Array);
        }
    }

    private static StorageUnavailableException Translate(string operation, AmazonServiceException ex)
    {
        string message = ex is DecryptionFailureException or EncryptionFailureException
            ? AwsMessages.SmKmsKeyFailure.Filled(operation)
            : AwsErrors.Describe(Service, operation, ex);
        return AwsErrors.Unavailable(message, ex);
    }

    /// <summary>Describes a response for Trace logs; the secret value only as a length.</summary>
    private static string DescribeResponse(object response) => response switch
    {
        CreateSecretResponse r => Invariant($"ARN={r.ARN}, VersionId={r.VersionId}"), // fixed text: AWS field names
        GetSecretValueResponse r => Invariant($"ARN={r.ARN}, VersionId={r.VersionId}, VersionStages=[{string.Join(",", r.VersionStages ?? [])}], SecretBinaryLength={r.SecretBinary?.Length ?? 0}, CreatedDate={r.CreatedDate:O}"), // fixed text: AWS field names
        DeleteSecretResponse r => Invariant($"ARN={r.ARN}, DeletionDate={r.DeletionDate:O}"), // fixed text: AWS field names
        RestoreSecretResponse r => Invariant($"ARN={r.ARN}"), // fixed text: AWS field names
        DescribeSecretResponse r => Invariant($"ARN={r.ARN}, DeletedDate={r.DeletedDate:O}"), // fixed text: AWS field names
        UpdateSecretVersionStageResponse r => Invariant($"ARN={r.ARN}"), // fixed text: AWS field names
        ListSecretsResponse r => Invariant($"Entries={r.SecretList?.Count ?? 0}, NextTokenSet={!string.IsNullOrEmpty(r.NextToken)}"), // fixed text: AWS field names
        _ => response.GetType().Name,
    };

    private static string DescribeTags(List<Tag>? tags) => tags is null ? string.Empty : string.Join(",", tags.Select(t => t.Key + "=" + t.Value));

    private static string Invariant(FormattableString value) => FormattableString.Invariant(value);

    private string NamespacePrefix(MaterialPartition partition)
    {
        if (partition.Namespace.IsDefault)
        {
            throw new ArgumentException(AwsMessages.SmPartitionUninitialized.CurrentValue, nameof(partition));
        }

        return options.Prefix + "/" + partition.Namespace.Value + "/";
    }

    private string SecretName(MaterialPartition partition, MaterialRecordId id)
    {
        if (id.IsDefault)
        {
            throw new ArgumentException(AwsMessages.SmRecordIdUninitialized.CurrentValue, nameof(id));
        }

        return NamespacePrefix(partition) + id.Value;
    }

    /// <summary>
    /// Reads the stored bytes (format byte and payload); <see langword="null"/> if missing, scheduled for deletion,
    /// destroyed (<see cref="DestroyedStage"/>) or purged (<see cref="PurgedStage"/>).
    /// </summary>
    private async Task<byte[]?> ReadStoredAsync(string name, CancellationToken cancellationToken)
    {
        GetSecretValueRequest request = new() { SecretId = name };
        GetSecretValueResponse response;
        try
        {
            response = await CallAsync("GetSecretValue", request, name, t => client.GetSecretValueAsync(request, t), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is ResourceNotFoundException or InvalidRequestException)
        {
            // InvalidRequestException: the secret is scheduled for deletion and its value cannot be retrieved.
            logger.LogAwsSmReadRefused(name, ex is ResourceNotFoundException ? "not-found" : "scheduled-for-deletion");
            return null;
        }

        if (response.VersionStages?.Find(s => s is DestroyedStage or PurgedStage) is { } label)
        {
            logger.LogAwsSmReadRefused(name, label);
            if (response.SecretBinary is { } destroyed)
            {
                ZeroBuffer(destroyed);
            }

            return null;
        }

        if (response.SecretBinary is not { } binary)
        {
            return [];
        }

        try
        {
            return binary.ToArray();
        }
        finally
        {
            ZeroBuffer(binary);
        }
    }

    /// <summary>
    /// Runs a call under the operation deadline and maps transient, throttling and authorization failures to
    /// <see cref="StorageUnavailableException"/>. Resource-state exceptions are left for the caller.
    /// </summary>
    private async Task<T> CallAsync<T>(string operation, AmazonWebServiceRequest request, string target, Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogAwsRequest(Service, operation, DescribeRequest(request));
        }

        long start = Stopwatch.GetTimestamp();
        try
        {
            T response = await AwsErrors.WithDeadlineAsync(Service, operation, options.OperationTimeout, call, cancellationToken).ConfigureAwait(false);
            AwsErrors.LogSucceeded(logger, Service, operation, target, start, response);
            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogAwsResponse(Service, operation, DescribeResponse(response!));
            }

            return response;
        }
        catch (AmazonServiceException ex) when (ex is not (ResourceNotFoundException or ResourceExistsException or InvalidRequestException))
        {
            StorageUnavailableException mapped = Translate(operation, ex);
            AwsErrors.LogFailed(logger, Service, operation, target, start, ex, nameof(StorageUnavailableException));
            throw mapped;
        }
        catch (AmazonServiceException ex)
        {
            // Resource-state errors: the caller decides (and logs its decision).
            AwsErrors.LogFailed(logger, Service, operation, target, start, ex, ex.GetType().Name);
            throw;
        }
        catch (StorageUnavailableException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogAwsCallTimedOut(Service, operation, target, options.OperationTimeout.TotalMilliseconds);
            throw;
        }
        catch (Exception ex) when (AwsErrors.IsTransport(ex))
        {
            logger.LogAwsCallUnreachable(Service, operation, target, ex.GetType().Name, AwsErrors.ElapsedMs(start));
#pragma warning disable MA0054 // The SDK exception can embed the raw request or response; only its classification is kept (see AwsErrors.Unavailable).
            throw new StorageUnavailableException(AwsMessages.ServiceUnreachable.Filled(Service, operation));
#pragma warning restore MA0054
        }
    }

    /// <summary>Describes a request for Trace logs: parameter names and non-secret values; the secret value only as a length.</summary>
    private string DescribeRequest(AmazonWebServiceRequest request) => request switch
    {
        CreateSecretRequest r => Invariant($"Name={r.Name}, KmsKeyId={r.KmsKeyId}, Tags=[{DescribeTags(r.Tags)}], SecretBinaryLength={r.SecretBinary?.Length ?? 0}, ClientRequestTokenSet={!string.IsNullOrEmpty(r.ClientRequestToken)}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        GetSecretValueRequest r => Invariant($"SecretId={r.SecretId}, VersionStage={r.VersionStage}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        DeleteSecretRequest r => Invariant($"SecretId={r.SecretId}, RecoveryWindowInDays={r.RecoveryWindowInDays}, ForceDeleteWithoutRecovery={r.ForceDeleteWithoutRecovery}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        RestoreSecretRequest r => Invariant($"SecretId={r.SecretId}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        DescribeSecretRequest r => Invariant($"SecretId={r.SecretId}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        UpdateSecretVersionStageRequest r => Invariant($"SecretId={r.SecretId}, VersionStage={r.VersionStage}, MoveToVersionId={r.MoveToVersionId}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        TagResourceRequest r => Invariant($"SecretId={r.SecretId}, Tags=[{DescribeTags(r.Tags)}], MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        ListSecretsRequest r => Invariant($"Filters=[{string.Join("; ", (r.Filters ?? []).Select(f => f.Key + "=" + string.Join("|", f.Values ?? [])))}], MaxResults={r.MaxResults}, IncludePlannedDeletion={r.IncludePlannedDeletion}, NextTokenSet={!string.IsNullOrEmpty(r.NextToken)}, MaxErrorRetry={options.MaxErrorRetry}"), // fixed text: AWS parameter names
        _ => request.GetType().Name,
    };
}
