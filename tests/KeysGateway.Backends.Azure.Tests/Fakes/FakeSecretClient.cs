using Azure;
using Azure.Security.KeyVault.Secrets;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>
/// An in-memory Key Vault secrets service: subclasses <see cref="SecretClient"/> (protected constructor, virtual
/// methods) and models the behaviours the store relies on: case-insensitive names, SetSecret adding versions,
/// soft delete with a fixed vault retention, 409 for soft-deleted names, purge protection, and 403 for disabled secrets.
/// </summary>
internal sealed class FakeSecretClient : SecretClient
{
    public static readonly Uri Vault = new("https://fake-vault.vault.azure.net/");

    private readonly Lock sync = new();
    private readonly Dictionary<string, Stored> active = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Stored> deleted = new(StringComparer.OrdinalIgnoreCase);
    private int versionCounter;

    public FakeFaults Faults { get; } = new();

    public bool PurgeProtection { get; set; }

    public int RetentionDays { get; set; } = 90;

    public DateTimeOffset Now { get; set; } = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    public int SetCount { get; private set; }

    public IReadOnlyCollection<string> ActiveNames
    {
        get
        {
            lock (sync)
            {
                return active.Keys.ToList();
            }
        }
    }

    /// <summary>Returns the stored value, content type and tags of an active secret (test inspection).</summary>
    public (string Value, string? ContentType, IReadOnlyDictionary<string, string> Tags) Inspect(string name)
    {
        lock (sync)
        {
            Stored s = active[name];
            return (s.Value, s.ContentType, new Dictionary<string, string>(s.Tags, StringComparer.Ordinal));
        }
    }

    public void Disable(string name)
    {
        lock (sync)
        {
            active[name].Enabled = false;
        }
    }

    /// <summary>Plants a foreign secret (not created by the store).</summary>
    public void Plant(string name, string value)
    {
        lock (sync)
        {
            active[name] = new Stored(name, value, null, new Dictionary<string, string>(StringComparer.Ordinal), NextVersion(), Now);
        }
    }

    public override async Task<Response<KeyVaultSecret>> GetSecretAsync(string name, string? version, CancellationToken cancellationToken)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (!active.TryGetValue(name, out Stored? stored))
            {
                throw new RequestFailedException(404, "A secret with the given name was not found.", "SecretNotFound", null);
            }

            if (!stored.Enabled)
            {
                // Key Vault: {"error":{"code":"Forbidden","message":"...","innererror":{"code":"SecretDisabled"}}}
                throw FakeResponse.Error(403, "Forbidden", "Operation get is not allowed on a disabled secret.", "SecretDisabled");
            }

            return Response.FromValue(ToSecret(stored), FakeResponse.Ok);
        }
    }

    public override async Task<Response<KeyVaultSecret>> SetSecretAsync(KeyVaultSecret secret, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (deleted.ContainsKey(secret.Name))
            {
                throw new RequestFailedException(409, "Secret is currently in a deleted but recoverable state, and its name cannot be reused.", "Conflict", null);
            }

            Stored stored = new(
                secret.Name,
                secret.Value,
                secret.Properties.ContentType,
                new Dictionary<string, string>(secret.Properties.Tags, StringComparer.Ordinal),
                NextVersion(),
                Now);
            active[secret.Name] = stored;
            SetCount++;
            return Response.FromValue(ToSecret(stored), FakeResponse.Ok);
        }
    }

    public override async Task<Response<SecretProperties>> UpdateSecretPropertiesAsync(SecretProperties properties, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (!active.TryGetValue(properties.Name, out Stored? stored) || properties.Version is null)
            {
                throw new RequestFailedException(404, "Not found.", "SecretNotFound", null);
            }

            stored.ContentType = properties.ContentType;
            stored.Enabled = properties.Enabled ?? stored.Enabled;
            stored.Tags = new Dictionary<string, string>(properties.Tags, StringComparer.Ordinal);
            return Response.FromValue(ToSecret(stored).Properties, FakeResponse.Ok);
        }
    }

    public override async Task<DeleteSecretOperation> StartDeleteSecretAsync(string name, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (!active.Remove(name, out Stored? stored))
            {
                throw new RequestFailedException(404, "Not found.", "SecretNotFound", null);
            }

            stored.ScheduledPurgeDate = Now.AddDays(RetentionDays);
            deleted[name] = stored;
            return new FakeDeleteSecretOperation(ToDeleted(stored));
        }
    }

    public override async Task<Response<DeletedSecret>> GetDeletedSecretAsync(string name, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            return deleted.TryGetValue(name, out Stored? stored)
                ? Response.FromValue(ToDeleted(stored), FakeResponse.Ok)
                : throw new RequestFailedException(404, "Not found.", "SecretNotFound", null);
        }
    }

    public override async Task<Response> PurgeDeletedSecretAsync(string name, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (!deleted.ContainsKey(name))
            {
                throw new RequestFailedException(404, "Not found.", "SecretNotFound", null);
            }

            if (PurgeProtection)
            {
                throw new RequestFailedException(403, "Operation 'purge' is not allowed because purge protection is enabled.", "Forbidden", null);
            }

            deleted.Remove(name);
            return new FakeResponse(204);
        }
    }

    public override async Task<RecoverDeletedSecretOperation> StartRecoverDeletedSecretAsync(string name, CancellationToken cancellationToken = default)
    {
        await Faults.GateAsync(cancellationToken);
        lock (sync)
        {
            if (!deleted.Remove(name, out Stored? stored))
            {
                throw new RequestFailedException(404, "Not found.", "SecretNotFound", null);
            }

            stored.ScheduledPurgeDate = null;
            active[name] = stored;
            return new FakeRecoverDeletedSecretOperation(ToSecret(stored).Properties);
        }
    }

    public override AsyncPageable<SecretProperties> GetPropertiesOfSecretsAsync(CancellationToken cancellationToken = default)
        => new FakePageable<SecretProperties>(
            async token =>
            {
                await Faults.GateAsync(token);
                lock (sync)
                {
                    return active.Values.Select(s => ToSecret(s).Properties).ToList();
                }
            },
            cancellationToken);

    public override AsyncPageable<DeletedSecret> GetDeletedSecretsAsync(CancellationToken cancellationToken = default)
        => new FakePageable<DeletedSecret>(
            async token =>
            {
                await Faults.GateAsync(token);
                lock (sync)
                {
                    return deleted.Values.Select(ToDeleted).ToList();
                }
            },
            cancellationToken);

    private static KeyVaultSecret ToSecret(Stored stored)
    {
        SecretProperties properties = SecretModelFactory.SecretProperties(
            new Uri(Vault, $"secrets/{stored.Name}/{stored.Version}"),
            Vault,
            stored.Name,
            stored.Version,
            managed: false,
            keyId: null,
            createdOn: stored.CreatedOn,
            updatedOn: stored.CreatedOn,
            recoveryLevel: "Recoverable");
        properties.ContentType = stored.ContentType;
        properties.Enabled = stored.Enabled;
        foreach (KeyValuePair<string, string> tag in stored.Tags)
        {
            properties.Tags[tag.Key] = tag.Value;
        }

        return SecretModelFactory.KeyVaultSecret(properties, stored.Value);
    }

    private static DeletedSecret ToDeleted(Stored stored)
    {
        KeyVaultSecret secret = ToSecret(stored);
        return SecretModelFactory.DeletedSecret(secret.Properties, stored.Value, new Uri(Vault, $"deletedsecrets/{stored.Name}"), stored.CreatedOn, stored.ScheduledPurgeDate);
    }

    private string NextVersion() => (++versionCounter).ToString("x32", System.Globalization.CultureInfo.InvariantCulture);

    private sealed class Stored(string name, string value, string? contentType, Dictionary<string, string> tags, string version, DateTimeOffset createdOn)
    {
        public string Name { get; } = name;

        public string Value { get; } = value;

        public string? ContentType { get; set; } = contentType;

        public Dictionary<string, string> Tags { get; set; } = tags;

        public string Version { get; } = version;

        public DateTimeOffset CreatedOn { get; } = createdOn;

        public bool Enabled { get; set; } = true;

        public DateTimeOffset? ScheduledPurgeDate { get; set; }
    }
}
