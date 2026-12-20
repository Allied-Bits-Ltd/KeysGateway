using System.Net;

using Amazon;
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// An in-memory Secrets Manager that models the behaviours the store relies on: name uniqueness with
/// <see cref="ResourceExistsException"/>, idempotent <c>ClientRequestToken</c>, pending deletion (unreadable, name reserved,
/// <see cref="InvalidRequestException"/>), restore, force delete, tags, version staging labels and paginated name-prefix
/// listing. No network.
/// </summary>
internal sealed class FakeSecretsManager : AmazonSecretsManagerClient
{
    private readonly Lock sync = new();
    private readonly Dictionary<string, Entry> secrets = new(StringComparer.Ordinal);

    public FakeSecretsManager()
        : base(new AnonymousAWSCredentials(), RegionEndpoint.EUCentral1)
    {
    }

    /// <summary>Gets or sets an exception thrown by the next call (then cleared).</summary>
    public Exception? NextFailure { get; set; }

    /// <summary>Gets or sets a delay applied to every call; it honours the cancellation token.</summary>
    public TimeSpan Delay { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a forced deletion leaves the secret pending deletion (restorable) instead
    /// of removing it at once, as the real service does until the asynchronous deletion completes.
    /// </summary>
    public bool AsynchronousForceDelete { get; set; }

    /// <summary>Gets or sets the page size used by ListSecrets (small, to exercise pagination).</summary>
    public int PageSize { get; set; } = 2;

    /// <summary>
    /// Gets the names of secrets that Secrets Manager refuses to delete with <see cref="InvalidRequestException"/>
    /// although they are not scheduled for deletion, as it does for a secret with replicas.
    /// </summary>
    public HashSet<string> Replicated { get; } = new(StringComparer.Ordinal);

    public List<CreateSecretRequest> Creates { get; } = [];

    public List<DeleteSecretRequest> Deletes { get; } = [];

    public List<MemoryStream> ReturnedBinaries { get; } = [];

    /// <summary>Gets the number of UpdateSecretVersionStage calls.</summary>
    public int StageUpdates { get; private set; }

    public int Count
    {
        get
        {
            lock (sync)
            {
                return secrets.Count;
            }
        }
    }

    public static AmazonSecretsManagerException Throttling()
        => new("Rate exceeded", ErrorType.Sender, "ThrottlingException", "req-1", HttpStatusCode.BadRequest);

    public static AmazonSecretsManagerException AccessDenied()
        => new("User is not authorized", ErrorType.Sender, "AccessDeniedException", "req-2", HttpStatusCode.BadRequest);

    public static AmazonSecretsManagerException ServiceError()
        => new InternalServiceErrorException("internal", ErrorType.Receiver, "InternalServiceError", "req-3", HttpStatusCode.InternalServerError);

    /// <summary>Creates a secret directly, with an unrelated request token.</summary>
    public void Seed(string name, byte[] value, params Tag[] tags)
    {
        lock (sync)
        {
            secrets[name] = new Entry(value.ToArray(), Guid.NewGuid().ToString("D"), DateTime.UtcNow) { Tags = [.. tags] };
        }
    }

    /// <summary>Simulates the end of a recovery window: the secret is gone and its name is free.</summary>
    public void CompleteDeletion(string name)
    {
        lock (sync)
        {
            secrets.Remove(name);
        }
    }

    public byte[]? RawValue(string name)
    {
        lock (sync)
        {
            return secrets.TryGetValue(name, out Entry? e) ? e.Value.ToArray() : null;
        }
    }

    public IReadOnlyList<Tag> TagsOf(string name)
    {
        lock (sync)
        {
            return secrets.TryGetValue(name, out Entry? e) ? [.. e.Tags] : [];
        }
    }

    public bool IsPendingDeletion(string name)
    {
        lock (sync)
        {
            return secrets.TryGetValue(name, out Entry? e) && e.DeletedDate is not null;
        }
    }

    public override async Task<CreateSecretResponse> CreateSecretAsync(CreateSecretRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] value = request.SecretBinary.ToArray();
        lock (sync)
        {
            Creates.Add(request);
            if (secrets.TryGetValue(request.Name, out Entry? existing))
            {
                if (existing.DeletedDate is not null)
                {
                    throw new InvalidRequestException("You can't create this secret because a secret with this name is already scheduled for deletion.");
                }

                if (string.Equals(existing.Token, request.ClientRequestToken, StringComparison.Ordinal) && existing.Value.AsSpan().SequenceEqual(value))
                {
                    return new CreateSecretResponse { Name = request.Name, VersionId = existing.Token };
                }

                throw new ResourceExistsException("The operation failed because the secret " + request.Name + " already exists.");
            }

            secrets[request.Name] = new Entry(value, request.ClientRequestToken, DateTime.UtcNow) { Tags = [.. request.Tags ?? []] };
            return new CreateSecretResponse { Name = request.Name, VersionId = request.ClientRequestToken };
        }
    }

    public override async Task<GetSecretValueResponse> GetSecretValueAsync(GetSecretValueRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Entry entry = Find(request.SecretId);
            if (entry.DeletedDate is not null)
            {
                throw new InvalidRequestException("You can't perform this operation on the secret because it was marked for deletion.");
            }

            byte[] copy = entry.Value.ToArray();
            MemoryStream binary = new(copy, 0, copy.Length, writable: true, publiclyVisible: true);
            ReturnedBinaries.Add(binary);
            return new GetSecretValueResponse
            {
                Name = request.SecretId,
                SecretBinary = binary,
                CreatedDate = entry.Created,
                VersionId = entry.Token,
                VersionStages = ["AWSCURRENT", .. entry.Stages],
            };
        }
    }

    public override async Task<DeleteSecretResponse> DeleteSecretAsync(DeleteSecretRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Deletes.Add(request);
            if (Replicated.Contains(request.SecretId) && secrets.ContainsKey(request.SecretId))
            {
                throw new InvalidRequestException("You can't delete secret " + request.SecretId + " that still has replica regions.");
            }

            if (request.ForceDeleteWithoutRecovery == true)
            {
                // Like the real service: force delete does not report missing secrets.
                if (AsynchronousForceDelete && secrets.TryGetValue(request.SecretId, out Entry? pending))
                {
                    pending.DeletedDate = DateTime.UtcNow;
                }
                else
                {
                    secrets.Remove(request.SecretId);
                }

                return new DeleteSecretResponse { Name = request.SecretId, DeletionDate = DateTime.UtcNow };
            }

            long window = request.RecoveryWindowInDays ?? 30;
            if (window is < 7 or > 30)
            {
                throw new InvalidParameterException("RecoveryWindowInDays must be between 7 and 30.");
            }

            Entry entry = Find(request.SecretId);
            if (entry.DeletedDate is not null)
            {
                throw new InvalidRequestException("You can't perform this operation on the secret because it was marked for deletion.");
            }

            entry.DeletedDate = DateTime.UtcNow.AddDays(window);
            return new DeleteSecretResponse { Name = request.SecretId, DeletionDate = entry.DeletedDate };
        }
    }

    public override async Task<RestoreSecretResponse> RestoreSecretAsync(RestoreSecretRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Find(request.SecretId).DeletedDate = null;
            return new RestoreSecretResponse { Name = request.SecretId };
        }
    }

    public override async Task<DescribeSecretResponse> DescribeSecretAsync(DescribeSecretRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Entry entry = Find(request.SecretId);
            return new DescribeSecretResponse { Name = request.SecretId, DeletedDate = entry.DeletedDate };
        }
    }

    public override async Task<TagResourceResponse> TagResourceAsync(TagResourceRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Entry entry = Find(request.SecretId);
            if (entry.DeletedDate is not null)
            {
                throw new InvalidRequestException("You can't perform this operation on the secret because it was marked for deletion.");
            }

            foreach (Tag tag in request.Tags)
            {
                entry.Tags.RemoveAll(t => string.Equals(t.Key, tag.Key, StringComparison.Ordinal));
                entry.Tags.Add(new Tag { Key = tag.Key, Value = tag.Value });
            }

            return new TagResourceResponse();
        }
    }

    public override async Task<UpdateSecretVersionStageResponse> UpdateSecretVersionStageAsync(UpdateSecretVersionStageRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            Entry entry = Find(request.SecretId);
            if (entry.DeletedDate is not null)
            {
                throw new InvalidRequestException("You can't perform this operation on the secret because it was marked for deletion.");
            }

            if (!string.Equals(request.MoveToVersionId, entry.Token, StringComparison.Ordinal))
            {
                throw new ResourceNotFoundException("Secrets Manager can't find the specified secret version.");
            }

            StageUpdates++;
            if (!entry.Stages.Contains(request.VersionStage))
            {
                entry.Stages.Add(request.VersionStage);
            }

            return new UpdateSecretVersionStageResponse { Name = request.SecretId };
        }
    }

    public override async Task<ListSecretsResponse> ListSecretsAsync(ListSecretsRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        lock (sync)
        {
            List<string> prefixes = request.Filters?.Where(f => f.Key == FilterNameStringType.Name).SelectMany(f => f.Values).ToList() ?? [];
            List<KeyValuePair<string, Entry>> matching = secrets
                .Where(kv => prefixes.Count == 0 || prefixes.Exists(p => kv.Key.StartsWith(p, StringComparison.Ordinal)))
                .Where(kv => request.IncludePlannedDeletion == true || kv.Value.DeletedDate is null)
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .ToList();
            int start = string.IsNullOrEmpty(request.NextToken) ? 0 : int.Parse(request.NextToken, System.Globalization.CultureInfo.InvariantCulture);
            int size = Math.Min(PageSize, request.MaxResults ?? 100);
            List<SecretListEntry> page = matching.Skip(start).Take(size).Select(kv => new SecretListEntry
            {
                Name = kv.Key,
                CreatedDate = kv.Value.Created,
                DeletedDate = kv.Value.DeletedDate,
                Tags = [.. kv.Value.Tags],
            }).ToList();
            int next = start + size;
            return new ListSecretsResponse
            {
                SecretList = page,
                NextToken = next < matching.Count ? next.ToString(System.Globalization.CultureInfo.InvariantCulture) : null,
            };
        }
    }

    private async Task EnterAsync(CancellationToken cancellationToken)
    {
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken).ConfigureAwait(false);
        }

        Exception? failure = NextFailure;
        if (failure is not null)
        {
            NextFailure = null;
            throw failure;
        }
    }

    private Entry Find(string name)
        => secrets.TryGetValue(name, out Entry? entry) ? entry : throw new ResourceNotFoundException("Secrets Manager can't find the specified secret.");

    private sealed class Entry(byte[] value, string token, DateTime created)
    {
        public byte[] Value { get; } = value;

        public string Token { get; } = token;

        public DateTime Created { get; } = created;

        public DateTime? DeletedDate { get; set; }

        public List<Tag> Tags { get; init; } = [];

        public List<string> Stages { get; } = [];
    }
}
