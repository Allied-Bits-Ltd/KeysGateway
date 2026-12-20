using System.Globalization;
using System.Text.Json;

using KeysGateway.Core;
using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Vault.Translations;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

using static KeysGateway.Vault.VaultHttp;

// C# string == is ordinal; Vault paths and methods are compared exactly.
#pragma warning disable MA0006

// Private helpers are grouped by the endpoint they serve rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Vault;

/// <summary>
/// Serves the Transit mounts of the Vault-compatible API: key create, read, list, config, rotate and delete; encrypt,
/// decrypt, rewrap (single and batch) and datakey.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Requests are read as leniently as Vault reads them: POST or PUT, a JSON body whatever its content type (or none),
/// <c>null</c> as an absent field, integers as decimal strings, an empty <c>context</c> or <c>associated_data</c> as
/// none.</item>
/// <item>Fields that would change the result but are not implemented are refused with 400, never ignored.</item>
/// <item>Plaintext, data keys and decoded contexts are held in buffers that are zeroed after use, and never logged.</item>
/// </list>
/// </remarks>
public sealed class TransitRequestHandler
{
    private const string MountType = "transit";
    private const string DefaultKeyType = "aes256-gcm96";
    private const char PathSeparator = '/';
    private const string FieldPlaintext = "plaintext";
    private const string FieldCiphertext = "ciphertext";
    private const string FieldContext = "context";
    private const string FieldNonce = "nonce";
    private const string FieldKeyVersion = "key_version";
    private const string FieldReference = "reference";
    private const string FieldBatchInput = "batch_input";
    private const string FieldAutoRotatePeriod = "auto_rotate_period";
    private const string ReasonBadBase64 = "bad-base64";
    private const string ReasonInvalidValue = "invalid-value";
    private const string ReasonUnsupported = "unsupported-field";
    private const string ReasonDuplicate = "duplicate-field";

    // The most items of one encrypt, decrypt or rewrap request: the service's limit, checked here before any item is read.
    private const int MaxBatchItems = 1000;

    // The value of an empty body.
    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement;

    private readonly TransitService transit;
    private readonly VaultApiOptions options;
    private readonly ILogger<TransitRequestHandler> logger;

    /// <summary>Initializes a new instance of the <see cref="TransitRequestHandler"/> class.</summary>
    /// <param name="transit">The Transit service.</param>
    /// <param name="options">The Vault API options (for the request body limit).</param>
    /// <param name="logger">The logger. Plaintext, ciphertext, contexts and keys are never logged.</param>
    public TransitRequestHandler(TransitService transit, VaultApiOptions options, ILogger<TransitRequestHandler> logger)
    {
        this.transit = transit;
        this.options = options;
        this.logger = logger;
    }

    private enum Endpoint
    {
        None,
        KeyList,
        Key,
        Config,
        Rotate,
        Encrypt,
        Decrypt,
        Rewrap,
        DataKeyPlaintext,
        DataKeyWrapped,
        DataKeyOther,
    }

    /// <summary>Returns the operation class of a request to a Transit mount, for metrics and the audit trail.</summary>
    /// <param name="pathInMount">The path after the mount.</param>
    /// <param name="method">The HTTP method, upper case.</param>
    /// <param name="list">Whether the request lists.</param>
    /// <returns>The class, for example <c>transit-encrypt</c>.</returns>
    internal static string Classify(string pathInMount, string method, bool list)
    {
        // A method the endpoint does not serve (answered 405) is not counted as the endpoint's operation.
        bool write = !list && method is "POST" or "PUT";
        return ParseRoute(pathInMount).Endpoint switch
        {
            Endpoint.KeyList when list => "transit-key-list",
            Endpoint.Key when write => "transit-key-create",
            Endpoint.Key when !list && method is "GET" => "transit-key-read",
            Endpoint.Key when !list && method is "DELETE" => "transit-key-delete",
            Endpoint.Config when write => "transit-key-config",
            Endpoint.Rotate when write => "transit-key-rotate",
            Endpoint.Encrypt when write => "transit-encrypt",
            Endpoint.Decrypt when write => "transit-decrypt",
            Endpoint.Rewrap when write => "transit-rewrap",
            Endpoint.DataKeyPlaintext or Endpoint.DataKeyWrapped when write => "transit-datakey",
            _ => "transit-unknown",
        };
    }

    /// <summary>Handles one authenticated request to a Transit mount.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <param name="principal">The principal of the token.</param>
    /// <param name="mount">The mount.</param>
    /// <param name="pathInMount">The path after the mount.</param>
    /// <param name="method">The HTTP method, upper case.</param>
    /// <param name="list">Whether the request lists (LIST, or GET with <c>list=true</c>).</param>
    /// <param name="ct">A cancellation token.</param>
    /// <returns>A task.</returns>
    internal async Task HandleAsync(HttpContext context, GatewayPrincipal principal, TransitMount mount, string pathInMount, string method, bool list, CancellationToken ct)
    {
        (Endpoint endpoint, string area, string key) = ParseRoute(pathInMount);
        string operation = Classify(pathInMount, method, list);
        string path = mount.Path + PathSeparator + pathInMount;
        logger.LogVaultTransitRouted(method, path, operation, mount.Path, mount.Namespace.Value, area, key);
        if (endpoint == Endpoint.None || (list && endpoint != Endpoint.KeyList))
        {
            // As Vault: LIST on a path that does not list is an unknown path.
            logger.LogVaultUnsupportedPath(method, path, mount.Path, 404, area);
            await ErrorAsync(context, 404, list && endpoint == Endpoint.None ? string.Empty : "unsupported path").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            return;
        }

        bool write = !list && method is "POST" or "PUT";
        if (endpoint == Endpoint.DataKeyOther && write)
        {
            logger.LogVaultUnsupportedPath(method, path, mount.Path, 400, area);
            await ErrorAsync(context, 400, "Invalid path, must be 'plaintext' or 'wrapped'").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            return;
        }

        bool allowed = endpoint switch
        {
            Endpoint.KeyList => list,
            Endpoint.Key => write || (!list && method is "GET" or "DELETE"),
            _ => write,
        };
        if (!allowed)
        {
            logger.LogVaultUnsupportedPath(method, path, mount.Path, 405, area);
            await ErrorAsync(context, 405, "unsupported operation").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            return;
        }

        if (endpoint == Endpoint.Key && write && !IsVaultKeyName(key))
        {
            // Vault's routes take a key name only if it matches framework.GenericNameRegex; any other name matches no
            // route, and Vault's router answers such a path with 404 "unsupported path", as the gateway answers its own
            // unknown paths. Only a create is refused: keys that an earlier version created with such names can still be
            // read, used, configured and deleted.
            logger.LogVaultTransitKeyNameRefused(operation, mount.Path, key, "create-refused");
            await ErrorAsync(context, 404, "unsupported path").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            return;
        }

        Request request = new(context, principal, mount, key, operation, ct);
        switch (endpoint)
        {
            case Endpoint.KeyList:
                await ListKeysAsync(request).ConfigureAwait(false);
                return;
            case Endpoint.Key when method == "GET":
                await ReadKeyAsync(request).ConfigureAwait(false);
                return;
            case Endpoint.Key when method == "DELETE":
                // A failure after the delete was committed is answered like any unexpected failure (500, logged as an
                // error), as for KV metadata deletes: never as a refusal that suggests the key still exists.
                await transit.DeleteKeyAsync(principal, mount, key, ct).ConfigureAwait(false);
                context.Response.StatusCode = 204;
                return;
            case Endpoint.Key:
            {
                // As Vault: 200 with the key's information, also when the key exists.
                TransitKeySettings settings;
                using (JsonBody body = await ReadObjectAsync(request, Endpoint.Key).ConfigureAwait(false))
                {
                    settings = ReadKeySettings(request, ObjectOf(body));
                }

                await WriteKeyInfoAsync(context, await transit.EnsureKeyAsync(principal, mount, key, settings, ct).ConfigureAwait(false)).ConfigureAwait(false);
                return;
            }

            case Endpoint.Config:
            {
                TransitKeyConfigChange change;
                using (JsonBody body = await ReadObjectAsync(request, Endpoint.Config).ConfigureAwait(false))
                {
                    change = ReadConfigChange(request, ObjectOf(body));
                }

                await WriteKeyInfoAsync(context, await transit.ConfigureKeyAsync(principal, mount, key, change, ct).ConfigureAwait(false)).ConfigureAwait(false);
                return;
            }

            case Endpoint.Rotate:
                // The body (optional) has no field the gateway implements; it is not read.
                await WriteKeyInfoAsync(context, await transit.RotateKeyAsync(principal, mount, key, ct).ConfigureAwait(false)).ConfigureAwait(false);
                return;
            case Endpoint.DataKeyPlaintext or Endpoint.DataKeyWrapped:
                await DataKeyAsync(request, endpoint == Endpoint.DataKeyPlaintext).ConfigureAwait(false);
                return;
            default:
                await CryptAsync(request, endpoint).ConfigureAwait(false);
                return;
        }
    }

    // keys | keys/<name> | keys/<name>/config | keys/<name>/rotate | encrypt|decrypt|rewrap/<name> | datakey/plaintext|wrapped/<name>
    private static (Endpoint Endpoint, string Area, string Key) ParseRoute(string pathInMount)
    {
        string[] s = pathInMount.TrimEnd('/').Split('/');
        string area = s[0];
        (Endpoint endpoint, string key) = s switch
        {
            ["keys"] => (Endpoint.KeyList, string.Empty),
            ["keys", { Length: > 0 } n] => (Endpoint.Key, n),
            ["keys", { Length: > 0 } n, "config"] => (Endpoint.Config, n),
            ["keys", { Length: > 0 } n, "rotate"] => (Endpoint.Rotate, n),
            ["encrypt", { Length: > 0 } n] => (Endpoint.Encrypt, n),
            ["decrypt", { Length: > 0 } n] => (Endpoint.Decrypt, n),
            ["rewrap", { Length: > 0 } n] => (Endpoint.Rewrap, n),
            ["datakey", "plaintext", { Length: > 0 } n] => (Endpoint.DataKeyPlaintext, n),
            ["datakey", "wrapped", { Length: > 0 } n] => (Endpoint.DataKeyWrapped, n),
            ["datakey", { Length: > 0 }, { Length: > 0 } n] => (Endpoint.DataKeyOther, n),
            _ => (Endpoint.None, string.Empty),
        };
        return (endpoint, area, key);
    }

    private async Task ListKeysAsync(Request r)
    {
        IReadOnlyList<string> keys = await transit.ListKeysAsync(r.Principal, r.Mount, r.Ct).ConfigureAwait(false);
        if (keys.Count == 0)
        {
            logger.LogVaultNotFound(r.Operation, "keys", r.Mount.Path);
            await ErrorAsync(r.Context, 404, string.Empty).ConfigureAwait(false); // Vault: an empty list is 404
            return;
        }

        await EnvelopeAsync(
            r.Context,
            200,
            w =>
            {
                w.WriteStartObject();
                w.WriteStartArray("keys");
                foreach (string key in keys)
                {
                    w.WriteStringValue(key);
                }

                w.WriteEndArray();
                w.WriteEndObject();
            },
            MountType).ConfigureAwait(false);
    }

    private async Task ReadKeyAsync(Request r)
    {
        TransitKeyInfo? info = await transit.ReadKeyAsync(r.Principal, r.Mount, r.Key, r.Ct).ConfigureAwait(false);
        if (info is null)
        {
            logger.LogVaultNotFound(r.Operation, r.Key, r.Mount.Path);
            await ErrorAsync(r.Context, 404, string.Empty).ConfigureAwait(false);
            return;
        }

        await WriteKeyInfoAsync(r.Context, info).ConfigureAwait(false);
    }

    // Every standard field of Vault's key read, in Vault's (alphabetical) order; strict clients need all of them. As in
    // Vault, the versions below min_decryption_version are archived and not listed.
    private static Task WriteKeyInfoAsync(HttpContext context, TransitKeyInfo info)
        => EnvelopeAsync(
            context,
            200,
            w =>
            {
                w.WriteStartObject();
                w.WriteBoolean("allow_plaintext_backup", info.AllowPlaintextBackup);
                w.WriteNumber(FieldAutoRotatePeriod, info.AutoRotatePeriodSeconds);
                if (info.Derived)
                {
                    w.WriteBoolean("convergent_encryption", info.ConvergentEncryption);
                    if (info.ConvergentEncryption)
                    {
                        w.WriteNumber("convergent_encryption_version", info.ConvergentVersion);
                    }
                }

                w.WriteBoolean("deletion_allowed", info.DeletionAllowed);
                w.WriteBoolean("derived", info.Derived);
                w.WriteBoolean("exportable", info.Exportable);
                w.WriteBoolean("imported_key", false);
                if (info.Derived)
                {
                    w.WriteString("kdf", info.Kdf);
                }

                w.WriteStartObject("keys");
                foreach ((int version, DateTimeOffset created) in info.Versions
                    .Where(v => v.Version >= info.MinDecryptionVersion)
                    .OrderBy(v => v.Version.ToString(CultureInfo.InvariantCulture), StringComparer.Ordinal))
                {
                    w.WriteNumber(version.ToString(CultureInfo.InvariantCulture), created.ToUnixTimeSeconds());
                }

                w.WriteEndObject();
                w.WriteNumber("latest_version", info.LatestVersion);
                w.WriteNumber("min_available_version", info.MinAvailableVersion);
                w.WriteNumber("min_decryption_version", info.MinDecryptionVersion);
                w.WriteNumber("min_encryption_version", info.MinEncryptionVersion);
                w.WriteString("name", info.Name);
                w.WriteBoolean("supports_decryption", true);
                w.WriteBoolean("supports_derivation", true);
                w.WriteBoolean("supports_encryption", true);
                w.WriteBoolean("supports_signing", false);
                w.WriteString("type", info.Type);
                w.WriteEndObject();
            },
            MountType);

    // keys/<name> create: the settings Vault accepts; the service refuses the values it does not implement.
    private TransitKeySettings ReadKeySettings(Request r, JsonElement body)
    {
        if (Int(r, body, "key_size") is not null and not 0)
        {
            // Vault's answer for every key type the gateway has (key_size applies to HMAC keys only).
            logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, "key_size", ReasonUnsupported);
            throw new GatewayException(GatewayError.InvalidRequest, "key_size is not valid for algorithm " + (Str(r, body, "type") ?? DefaultKeyType)); // fixed text: Vault-compatible error that clients match on
        }

        foreach (string managed in (string[])["managed_key_name", "managed_key_id"])
        {
            if (HasText(r, body, managed))
            {
                throw Unsupported(r, managed);
            }
        }

        return new TransitKeySettings
        {
            Type = Str(r, body, "type"),
            Derived = Bool(r, body, "derived") ?? false,
            ConvergentEncryption = Bool(r, body, "convergent_encryption") ?? false,
            Exportable = Bool(r, body, "exportable") ?? false,
            AllowPlaintextBackup = Bool(r, body, "allow_plaintext_backup") ?? false,
            AutoRotatePeriodSeconds = AutoRotatePeriod(r, body) ?? 0,
        };
    }

    private TransitKeyConfigChange ReadConfigChange(Request r, JsonElement body) => new()
    {
        MinDecryptionVersion = Int(r, body, "min_decryption_version"),
        MinEncryptionVersion = Int(r, body, "min_encryption_version"),
        DeletionAllowed = Bool(r, body, "deletion_allowed"),
        Exportable = Bool(r, body, "exportable"),
        AllowPlaintextBackup = Bool(r, body, "allow_plaintext_backup"),
        AutoRotatePeriodSeconds = AutoRotatePeriod(r, body),
    };

    // auto_rotate_period: seconds as a number or a string, or a duration string. Only zero is implemented; any other
    // duration is passed on as a non-zero value, which the service refuses.
    private long? AutoRotatePeriod(Request r, JsonElement body)
    {
        if (!body.TryGetProperty(FieldAutoRotatePeriod, out JsonElement value))
        {
            return null;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Null:
                return null;
            case JsonValueKind.Number when value.TryGetInt64(out long seconds):
                return seconds;
            case JsonValueKind.String:
                string text = value.GetString()!;
                if (long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long parsed))
                {
                    return parsed;
                }

                string number = text.TrimEnd('n', 'u', 'µ', 'm', 's', 'h');
                return number.Length == 0 || number.All(c => c is '0' or '.') ? 0 : 1;
            default:
                throw FieldInvalid(r, FieldAutoRotatePeriod);
        }
    }

    private async Task DataKeyAsync(Request r, bool includePlaintext)
    {
        int bits;
        int? keyVersion;
        using (JsonBody received = await ReadObjectAsync(r, includePlaintext ? Endpoint.DataKeyPlaintext : Endpoint.DataKeyWrapped).ConfigureAwait(false))
        {
            JsonElement body = ObjectOf(received);
            RefuseItemOptions(r, body); // Vault's datakey takes associated_data too
            if (HasText(r, body, FieldNonce))
            {
                throw Unsupported(r, FieldNonce);
            }

            // A context is ignored for keys without derivation, as Vault does; it must still be Base64.
            if (ContextLength(r, body, out _) < 0)
            {
                throw BadBase64(r, FieldContext);
            }

            bits = Int(r, body, "bits") ?? 256;
            keyVersion = Int(r, body, FieldKeyVersion);
        }

        TransitDataKey dataKey = await transit.GenerateDataKeyAsync(r.Principal, r.Mount, r.Key, bits, keyVersion, includePlaintext, r.Ct).ConfigureAwait(false);
        using (dataKey.Plaintext)
        {
            await EnvelopeAsync(
                r.Context,
                200,
                w =>
                {
                    w.WriteStartObject();
                    w.WriteString(FieldCiphertext, dataKey.Ciphertext);
                    w.WriteNumber(FieldKeyVersion, dataKey.KeyVersion);
                    if (dataKey.Plaintext is { } plaintext)
                    {
                        w.WriteBase64String(FieldPlaintext, plaintext.Span);
                    }

                    w.WriteEndObject();
                },
                MountType).ConfigureAwait(false);
        }
    }

    // encrypt, decrypt and rewrap: a single item (the body itself) or batch_input.
    private async Task CryptAsync(Request r, Endpoint endpoint)
    {
        // The permission is checked before the body is read, the number of items before any item is read or logged.
        using JsonBody received = await ReadObjectAsync(r, endpoint).ConfigureAwait(false);
        JsonElement body = ObjectOf(received);
        RefuseItemOptions(r, body);
        (List<JsonElement> nodes, bool batch) = ItemNodes(r, body);
        if (batch)
        {
            // Each item can carry the same options as the body; ignoring one would answer as if it had been applied.
            foreach (JsonElement node in nodes)
            {
                RefuseItemOptions(r, node);
            }

            if (nodes.Select(n => HasText(r, n, FieldContext)).Distinct().Count() > 1)
            {
                logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, FieldContext, "context-in-some-items");
                throw new GatewayException(GatewayError.InvalidRequest, "context should be set either in all the request blocks or in none"); // fixed text: Vault-compatible error that clients match on
            }
        }

        int? partialFailureCode = Int(r, body, "partial_failure_response_code");

        // Items the handler already refused (bad Base64) carry their error text; the rest go to the service.
        string?[] refused = new string?[nodes.Count];
        string?[] references = [.. nodes.Select(n => Str(r, n, FieldReference))];
        List<TransitItem> items = [];
        List<int> positions = [];
        TransitItemResult?[] results = new TransitItemResult?[nodes.Count];
        try
        {
            for (int i = 0; i < nodes.Count; i++)
            {
                (TransitItem? item, refused[i]) = ReadItem(r, endpoint, nodes[i]);
                if (item is not null)
                {
                    items.Add(item);
                    positions.Add(i);
                }
            }

            IReadOnlyList<TransitItemResult> done = endpoint switch
            {
                Endpoint.Encrypt => await transit.EncryptAsync(r.Principal, r.Mount, r.Key, items, AutoCreateSettings(r, body, nodes), r.Ct).ConfigureAwait(false),
                Endpoint.Decrypt => await transit.DecryptAsync(r.Principal, r.Mount, r.Key, items, r.Ct).ConfigureAwait(false),
                _ => await transit.RewrapAsync(r.Principal, r.Mount, r.Key, items, r.Ct).ConfigureAwait(false),
            };
            for (int i = 0; i < done.Count; i++)
            {
                results[positions[i]] = done[i];
                if (done[i].Error != TransitItemError.None)
                {
                    refused[positions[i]] = TransitItemErrorTexts.Describe(done[i].Error, done[i].KeyVersion, EncryptionSide(endpoint, items[i], done[i])).ProtocolText;
                }
            }

            await WriteCryptResultAsync(r, endpoint, batch, partialFailureCode, refused, references, results).ConfigureAwait(false);
        }
        finally
        {
            foreach (TransitItem item in items)
            {
                item.Plaintext?.Dispose();
            }

            foreach (TransitItemResult? result in results)
            {
                result?.Plaintext?.Dispose();
            }
        }
    }

    private async Task WriteCryptResultAsync(
        Request r, Endpoint endpoint, bool batch, int? partialFailureCode, string?[] refused, string?[] references, TransitItemResult?[] results)
    {
        int failed = refused.Count(e => e is not null);
        if (!batch)
        {
            if (failed > 0)
            {
                logger.LogVaultTransitOutcome(r.Operation, r.Mount.Path, r.Key, 1, 1, false, 400);
                await ErrorAsync(r.Context, 400, refused[0]!).ConfigureAwait(false);
                return;
            }

            logger.LogVaultTransitOutcome(r.Operation, r.Mount.Path, r.Key, 1, 0, false, 200);
            TransitItemResult result = results[0]!;
            await EnvelopeAsync(r.Context, 200, w => WriteResult(w, endpoint, result, null, item: false), MountType).ConfigureAwait(false);
            return;
        }

        // As Vault: 400 when an item failed, unless some succeeded and the request names a valid status for that. A rewrap
        // batch answers 200 whatever its items.
        int status = failed == 0 || endpoint == Endpoint.Rewrap ? 200 : 400;
        if (failed > 0 && failed < refused.Length && partialFailureCode is >= 200 and <= 599 and not (204 or 205 or 304) && endpoint != Endpoint.Rewrap)
        {
            // Vault takes 1 to 599 and falls back to 400 for other values. A status below 200 is not a final answer in
            // HTTP, and 204, 205 and 304 cannot carry the batch results (the server would abort the response), so the
            // gateway falls back for those too.
            status = partialFailureCode.Value;
        }

        // The status is the client's choice here; the audit outcome comes from the items. A batch with any success has
        // released ciphertexts or plaintexts, whatever status the client asked for.
        VaultHttp.SetOutcome(
            r.Context,
            failed == refused.Length ? RequestOutcome.Rejected : RequestOutcome.Success,
            string.Create(CultureInfo.InvariantCulture, $"{status} items={refused.Length} failed={failed}")); // fixed text: machine-readable audit value

        logger.LogVaultTransitOutcome(r.Operation, r.Mount.Path, r.Key, refused.Length, failed, true, status);
        await EnvelopeAsync(
            r.Context,
            status,
            w =>
            {
                w.WriteStartObject();
                w.WriteStartArray("batch_results");
                for (int i = 0; i < results.Length; i++)
                {
                    WriteResult(w, endpoint, refused[i] is null ? results[i] : null, refused[i], item: true, references[i]);
                }

                w.WriteEndArray();
                w.WriteEndObject();
            },
            MountType).ConfigureAwait(false);
    }

    // One result: ciphertext and key_version (encrypt, rewrap) or plaintext (decrypt); in a batch also error and reference.
    private static void WriteResult(Utf8JsonWriter w, Endpoint endpoint, TransitItemResult? result, string? error, bool item, string? reference = null)
    {
        w.WriteStartObject();
        if (result is not null)
        {
            if (endpoint == Endpoint.Decrypt)
            {
                w.WriteBase64String(FieldPlaintext, result.Plaintext!.Span);
            }
            else
            {
                w.WriteString(FieldCiphertext, result.Ciphertext);
                w.WriteNumber(FieldKeyVersion, result.KeyVersion);
            }
        }

        if (error is not null)
        {
            w.WriteString("error", error);
            if (endpoint == Endpoint.Decrypt)
            {
                w.WriteString(FieldPlaintext, string.Empty);
            }
        }

        if (item)
        {
            w.WriteString(FieldReference, reference ?? string.Empty);
        }

        w.WriteEndObject();
    }

    // Whether a version error of a rewrap item concerns the target version: the service checks the ciphertext's
    // version first, so an error with the ciphertext's version is about the ciphertext.
    private static bool EncryptionSide(Endpoint endpoint, TransitItem item, TransitItemResult result) => endpoint switch
    {
        Endpoint.Encrypt => true,
        Endpoint.Decrypt => false,
        _ => !TransitCiphertext.TryParse(item.Ciphertext, out int version, out _, out _) || version != result.KeyVersion,
    };

    // Options of an encrypt, decrypt or rewrap item (or the body), or of a datakey body, that the gateway does not implement. Vault authenticates
    // associated_data with the ciphertext: a ciphertext made without it would decrypt under any associated data.
    private void RefuseItemOptions(Request r, JsonElement node)
    {
        if (HasText(r, node, "associated_data"))
        {
            throw Unsupported(r, "associated_data");
        }

        RefusePaddingScheme(r, node);
    }

    // padding_scheme selects an RSA padding; no key type the gateway has uses one, and a value would change the result.
    private void RefusePaddingScheme(Request r, JsonElement node)
    {
        if (HasText(r, node, "padding_scheme"))
        {
            throw Unsupported(r, "padding_scheme");
        }
    }

    // The single item (the body) or the objects of batch_input.
    private (List<JsonElement> Nodes, bool Batch) ItemNodes(Request r, JsonElement body)
    {
        if (!body.TryGetProperty(FieldBatchInput, out JsonElement batch) || batch.ValueKind == JsonValueKind.Null)
        {
            return ([body], false);
        }

        if (batch.ValueKind == JsonValueKind.Array && batch.GetArrayLength() == 0)
        {
            logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, FieldBatchInput, "missing-batch-input");
            throw new GatewayException(GatewayError.InvalidRequest, "missing batch input to process"); // fixed text: Vault-compatible error that clients match on
        }

        if (batch.ValueKind != JsonValueKind.Array || batch.EnumerateArray().Any(n => n.ValueKind != JsonValueKind.Object))
        {
            throw FieldInvalid(r, FieldBatchInput);
        }

        List<JsonElement> nodes = [.. batch.EnumerateArray()];
        foreach (JsonElement node in nodes)
        {
            RefuseDuplicateNames(r, node);
        }

        return (nodes, true);
    }

    // Reads one item: the item, or the text of the error that refuses it. Values of the wrong kind refuse the request.
    private (TransitItem? Item, string? Error) ReadItem(Request r, Endpoint endpoint, JsonElement node)
    {
        int? keyVersion = endpoint == Endpoint.Decrypt ? null : Int(r, node, FieldKeyVersion);
        string? ciphertext = endpoint == Endpoint.Encrypt ? null : Str(r, node, FieldCiphertext);
        bool hasNonce = HasText(r, node, FieldNonce);
        int contextLength = ContextLength(r, node, out int contextError);
        if (contextLength < 0)
        {
            return (null, BadBase64Item(r, FieldContext, contextError));
        }

        TransitItem item = new()
        {
            Ciphertext = ciphertext,
            ContextLength = contextLength,
            HasNonce = hasNonce,
            KeyVersion = keyVersion,
            Reference = Str(r, node, FieldReference),
        };
        if (endpoint != Endpoint.Encrypt)
        {
            return (item, null);
        }

        if (node.TryGetProperty(FieldPlaintext, out JsonElement value) && value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
        {
            throw FieldInvalid(r, FieldPlaintext);
        }

        if (!TransitJson.TryGetBase64(node, FieldPlaintext, out KeyMaterial? plaintext, out int plaintextError))
        {
            plaintext?.Dispose();
            return (null, BadBase64Item(r, FieldPlaintext, plaintextError));
        }

        // The caller owns the plaintext from here and disposes it with the item.
        return (item with { Plaintext = plaintext }, null);
    }

    // Vault passes on its Base64 decoder's error, which names the offset of the first bad character.
    private string BadBase64Item(Request r, string field, int offset)
    {
        logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, field, ReasonBadBase64);
        return string.Create(CultureInfo.InvariantCulture, $"illegal base64 data at input byte {offset}"); // fixed text: Vault-compatible error that clients match on
    }

    // The decoded length of an item's context (0 when absent or empty), or -1 when it is not Base64 (with the offset of the
    // error). The decoded bytes are zeroed at once: keys without derivation ignore the context.
    private int ContextLength(Request r, JsonElement node, out int errorOffset)
    {
        if (node.TryGetProperty(FieldContext, out JsonElement value) && value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
        {
            throw FieldInvalid(r, FieldContext);
        }

        bool valid = TransitJson.TryGetBase64(node, FieldContext, out KeyMaterial? context, out errorOffset);
        using (context)
        {
            return valid ? context?.Length ?? 0 : -1;
        }
    }

    // Encrypt creates a missing key (with Create) as Vault's upsert does: with the request's type, and as a derived key
    // when the first item has a context (refused: the gateway has no derived keys). A name that Vault's routes would not
    // take is never created (see IsVaultKeyName); an existing key with such a name is still served.
    private TransitKeySettings? AutoCreateSettings(Request r, JsonElement body, List<JsonElement> nodes)
    {
        TransitKeySettings settings = new()
        {
            Type = Str(r, body, "type"),
            ConvergentEncryption = Bool(r, body, "convergent_encryption") ?? false,
            Derived = HasText(r, nodes[0], FieldContext),
        };
        if (!IsVaultKeyName(r.Key))
        {
            logger.LogVaultTransitKeyNameRefused(r.Operation, r.Mount.Path, r.Key, "no-auto-create");
            return null;
        }

        return settings;
    }

    /// <summary>
    /// Whether a key name matches Vault's <c>framework.GenericNameRegex</c>, <c>\w(([\w-.]+)?\w)?</c>, with Go's ASCII
    /// <c>\w</c>: letters, digits and <c>_</c>, and <c>-</c> and <c>.</c> inside the name only.
    /// </summary>
    /// <param name="name">The key name.</param>
    /// <returns><see langword="true"/> if Vault's routes would take the name.</returns>
    internal static bool IsVaultKeyName(string name)
    {
        static bool IsWord(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';
        return name.Length > 0 && IsWord(name[0]) && IsWord(name[^1]) && name.All(c => IsWord(c) || c is '-' or '.');
    }

    // Reads the body as a JSON object (an empty body is an empty object) and traces its shape: field names only. The
    // permission is checked before the body is read and, for encrypt, decrypt and rewrap, the number of items before any
    // item is read, so that a refused request costs no work and no log event per item. The caller disposes the body,
    // which zeroes its buffer.
    private async Task<JsonBody> ReadObjectAsync(Request r, Endpoint endpoint)
    {
        RequireAccess(r, endpoint);
        JsonBody received = await ReadJsonBodyAsync(r.Context, options.MaxRequestBodySize, logger).ConfigureAwait(false);
        try
        {
            if (received.Root is { ValueKind: not JsonValueKind.Object })
            {
                throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.BodyMustBeJsonObject.GetValue(c)));
            }

            JsonElement body = ObjectOf(received);
            if (endpoint is Endpoint.Encrypt or Endpoint.Decrypt or Endpoint.Rewrap)
            {
                RefuseTooManyItems(r, body);
            }

            RefuseDuplicateNames(r, body);
            if (logger.IsEnabled(LogLevel.Trace))
            {
                TraceBody(r, body);
            }

            return received;
        }
        catch
        {
            received.Dispose();
            throw;
        }
    }

    private void TraceBody(Request r, JsonElement body)
    {
        bool batch = body.TryGetProperty(FieldBatchInput, out JsonElement input) && input.ValueKind == JsonValueKind.Array;
        List<JsonElement> items = batch ? [.. input.EnumerateArray().Where(n => n.ValueKind == JsonValueKind.Object)] : [body];
        string itemFields = batch
            ? string.Join(", ", items.SelectMany(o => o.EnumerateObject().Select(p => p.Name)).Distinct(StringComparer.Ordinal))
            : string.Empty;

        // Lengths only (characters of the Base64 or ciphertext text, summed over the items); never the values.
        long Length(string field) => items.Sum(o => TransitJson.TextLength(o, field));
        string fields = string.Join(", ", body.EnumerateObject().Select(p => p.Name));
        logger.LogVaultTransitBody(r.Operation, r.Mount.Path, r.Key, fields, batch ? input.GetArrayLength() : -1, itemFields, Length(FieldPlaintext), Length(FieldCiphertext), Length(FieldContext));
    }

    // The service checks the same permission and namespace; checking them here refuses the request before its body is
    // read, so a token without the permission cannot make the gateway read, parse and decode a body's worth of input.
    // The permission depends only on the endpoint (an encrypt that would create its key also needs Create; the service
    // checks that once it knows the key is missing).
    private void RequireAccess(Request r, Endpoint endpoint)
    {
        GatewayPermissions required = endpoint switch
        {
            Endpoint.Key => GatewayPermissions.Create,
            Endpoint.Config => GatewayPermissions.Lifecycle,
            Endpoint.Encrypt or Endpoint.DataKeyPlaintext or Endpoint.DataKeyWrapped => GatewayPermissions.Encrypt,
            Endpoint.Decrypt => GatewayPermissions.Decrypt,
            Endpoint.Rewrap => GatewayPermissions.Encrypt | GatewayPermissions.Decrypt,
            _ => throw new ArgumentOutOfRangeException(nameof(endpoint)),
        };
        GatewayPermissions missing = required & ~r.Principal.Permissions;
        string reason;
        if (missing != GatewayPermissions.None)
        {
            reason = "permission-missing";
        }
        else if (r.Principal.Namespace != r.Mount.Namespace)
        {
            reason = "namespace-mismatch";
        }
        else
        {
            return;
        }

        logger.LogVaultTransitAccessRefused(r.Operation, r.Mount.Path, r.Key, r.Principal.Id, reason, missing.ToString());
        throw new GatewayException(GatewayError.PermissionDenied, "permission denied"); // fixed text: Vault-compatible error that clients match on
    }

    // The service's limit, checked before the items are read.
    private void RefuseTooManyItems(Request r, JsonElement body)
    {
        if (body.TryGetProperty(FieldBatchInput, out JsonElement batch) && batch.ValueKind == JsonValueKind.Array && batch.GetArrayLength() > MaxBatchItems)
        {
            int count = batch.GetArrayLength();
            logger.LogVaultTransitBatchTooLarge(r.Operation, r.Mount.Path, r.Key, count, MaxBatchItems);
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TransitBatchTooLarge.Filled(c, count, MaxBatchItems)));
        }
    }

    // Vault takes the last of duplicated fields; the gateway refuses them (a documented difference).
    private void RefuseDuplicateNames(Request r, JsonElement o)
    {
        if (TransitJson.FindDuplicateName(o) is { } name)
        {
            logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, name, ReasonDuplicate);
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.InvalidValueInRequestBody.GetValue(c)));
        }
    }

    private static JsonElement ObjectOf(JsonBody body) => body.Root ?? EmptyObject;

    private int? Int(Request r, JsonElement o, string field) => TransitJson.TryGetInt(o, field, out int? value) ? value : throw FieldInvalid(r, field);

    private bool? Bool(Request r, JsonElement o, string field) => TransitJson.TryGetBool(o, field, out bool? value) ? value : throw FieldInvalid(r, field);

    // Not for secret values (plaintext, context): those are read with TransitJson.TryGetBase64 or HasText.
    private string? Str(Request r, JsonElement o, string field) => TransitJson.TryGetString(o, field, out string? value) ? value : throw FieldInvalid(r, field);

    // Whether a field is a non-empty string, without copying it.
    private bool HasText(Request r, JsonElement o, string field) => TransitJson.TryHasText(o, field, out bool present) ? present : throw FieldInvalid(r, field);

    private GatewayException FieldInvalid(Request r, string field)
    {
        logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, field, ReasonInvalidValue);
        return new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.TransitFieldInvalid.Filled(c, field)));
    }

    private GatewayException Unsupported(Request r, string field)
    {
        logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, field, ReasonUnsupported);
        return new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => CoreMessages.TransitSettingNotSupported.Filled(c, field)));
    }

    private GatewayException BadBase64(Request r, string field)
    {
        logger.LogVaultTransitFieldRefused(r.Operation, r.Mount.Path, r.Key, field, ReasonBadBase64);
        return new GatewayException(GatewayError.InvalidRequest, "failed to base64-decode " + field); // fixed text: Vault-compatible error that clients match on
    }

    /// <summary>The parts of a Transit request that every endpoint needs.</summary>
    /// <param name="Context">The HTTP context.</param>
    /// <param name="Principal">The principal.</param>
    /// <param name="Mount">The mount.</param>
    /// <param name="Key">The key name, empty for the key list.</param>
    /// <param name="Operation">The operation class.</param>
    /// <param name="Ct">The cancellation token.</param>
    private sealed record Request(HttpContext Context, GatewayPrincipal Principal, TransitMount Mount, string Key, string Operation, CancellationToken Ct);
}
