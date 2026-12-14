using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core;
using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;
using KeysGateway.Core.Transit;
using KeysGateway.Localization;
using KeysGateway.Storage;
using KeysGateway.Vault.Translations;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using static KeysGateway.Vault.VaultHttp;

// C# string == is ordinal; Vault paths and methods are compared exactly.
#pragma warning disable MA0006

// Private helpers are grouped by the request flow they serve rather than by static/instance.
#pragma warning disable SA1204

namespace KeysGateway.Vault;

/// <summary>
/// Handles Vault API requests: KV v2 data, metadata, delete/undelete/destroy and config endpoints,
/// plus sys/mounts, sys/internal/ui/mounts, sys/health, auth/token/lookup-self
/// and auth/token/renew-self. Requests to Transit mounts go to the <see cref="TransitRequestHandler"/>.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Paths are taken from the raw request target and percent-decoded once, like Vault, so encoded names work and
/// "." / ".." segments are refused rather than normalized.</item>
/// <item>Tokens come from <c>X-Vault-Token</c>, else <c>Authorization: Bearer</c>. Failures return 403 "permission denied".</item>
/// <item><c>X-Vault-Namespace</c> is prefixed to the path for mount resolution, within the token's mounts only.</item>
/// <item>Responses use the Vault envelope; errors use <c>{"errors":[...]}</c> with Vault's status codes.</item>
/// </list>
/// </remarks>
public sealed class VaultRequestHandler
{
    private readonly KvService kv;
    private readonly TransitRequestHandler? transit;
    private readonly VaultTokenAuthenticator authenticator;
    private readonly VaultApiOptions options;
    private readonly ILogger<VaultRequestHandler> logger;
    private readonly RequestAudit? audit;
    private readonly PrincipalRateLimiter? rateLimiter;

    /// <summary>Initializes a new instance of the <see cref="VaultRequestHandler"/> class.</summary>
    /// <param name="kv">The KV service.</param>
    /// <param name="authenticator">The token authenticator.</param>
    /// <param name="options">The options.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="audit">Records one audit event per request, or <see langword="null"/> for none.</param>
    /// <param name="rateLimiter">The per-principal rate limit, or <see langword="null"/> for none.</param>
    /// <param name="transit">
    /// Serves the requests to Transit mounts, or <see langword="null"/> for a host without Transit: requests to a Transit
    /// mount are then answered 404, like a path without an endpoint.
    /// </param>
    public VaultRequestHandler(
        KvService kv,
        VaultTokenAuthenticator authenticator,
        VaultApiOptions options,
        ILogger<VaultRequestHandler> logger,
        RequestAudit? audit = null,
        PrincipalRateLimiter? rateLimiter = null,
        TransitRequestHandler? transit = null)
    {
        this.kv = kv;
        this.transit = transit;
        this.authenticator = authenticator;
        this.options = options;
        this.logger = logger;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
    }

    /// <summary>Handles one request, and records its metric and audit event.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A task.</returns>
    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        long started = Stopwatch.GetTimestamp();
        RequestInfo info = new();
        try
        {
            await HandleCoreAsync(context, info).ConfigureAwait(false);
        }
        finally
        {
            int status = context.Response.StatusCode;
            string outcome = status switch
            {
                < 300 => RequestOutcome.Success,
                403 or 401 => RequestOutcome.Denied,
                404 => RequestOutcome.NotFound,
                429 => RequestOutcome.RateLimited,
                503 => RequestOutcome.Unavailable,
                >= 500 => RequestOutcome.Error,
                _ => RequestOutcome.Rejected,
            };
            TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
            GatewayMetrics.RecordRequest("vault", info.Operation, outcome, elapsed);
            if (info.Probe)
            {
                logger.LogVaultProbeCompleted(info.Operation, status, elapsed.TotalMilliseconds);
            }
            else
            {
                logger.LogVaultRequestCompleted(info.Method, info.Path, info.Operation, info.Principal ?? "(unauthenticated)", status, elapsed.TotalMilliseconds);
                string remote = context.Connection.RemoteIpAddress?.ToString() ?? "?";
                audit?.Record("vault", info.Principal ?? "(unauthenticated)", remote, info.Namespace, info.Operation, info.Target, outcome, status.ToString(CultureInfo.InvariantCulture));
            }
        }
    }

    private async Task HandleCoreAsync(HttpContext context, RequestInfo info)
    {
        context.Response.Headers.CacheControl = "no-store";
        CancellationToken ct = context.RequestAborted;
        string remote = context.Connection.RemoteIpAddress?.ToString() ?? "?";
        info.Method = context.Request.Method.ToUpperInvariant();
        try
        {
            if (!TryParseTarget(context, out string path, out Dictionary<string, string> query))
            {
                info.Operation = "invalid-path";
                logger.LogVaultInvalidPath(info.Method, remote, "/v1/");
                await ErrorAsync(context, 400, "invalid request path").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            string method = info.Method;
            info.Path = path;
            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogVaultRequestReceived(method, path, remote, string.Join(", ", query.Keys), context.Request.ContentLength?.ToString(CultureInfo.InvariantCulture) ?? "-");
            }

            bool list = method == "LIST" || (method == "GET" && query.TryGetValue("list", out string? l) && ParseBool(l));

            // Unauthenticated status endpoints (probes): metrics only, no audit event, no rate limit.
            if (path == "sys/health" && method is "GET" or "HEAD")
            {
                (info.Operation, info.Probe) = ("sys-health", true);
                await HealthAsync(context).ConfigureAwait(false);
                return;
            }

            if (path == "sys/seal-status" && method == "GET")
            {
                (info.Operation, info.Probe) = ("sys-seal-status", true);
                await SealStatusAsync(context).ConfigureAwait(false);
                return;
            }

            if (path == "sys/leader" && method == "GET")
            {
                (info.Operation, info.Probe) = ("sys-leader", true);
                await LeaderAsync(context).ConfigureAwait(false);
                return;
            }

            string? token = context.Request.Headers["X-Vault-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(token) && context.Request.Headers.Authorization.FirstOrDefault() is { } auth
                && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                token = auth[7..].Trim();
            }

            string? vaultNamespace = context.Request.Headers["X-Vault-Namespace"].FirstOrDefault();
            string nsPrefix = string.IsNullOrEmpty(vaultNamespace) ? string.Empty : vaultNamespace.Trim('/') + "/";
            (GatewayPrincipal Principal, VaultTokenEntry Entry)? identity = authenticator.Authenticate(token);
            List<KvMount> mounts = identity is null ? [] : [.. authenticator.MountsFor(identity.Value.Entry)];
            List<TransitMount> transitMounts = identity is null ? [] : [.. authenticator.TransitMountsFor(identity.Value.Entry)];

            // The operation class depends on the type of the mount the path falls in: among the token's own mounts once
            // it is known (the same path can be a mount of another type in another namespace), else among all mounts.
            info.Operation = identity is null
                ? ClassifyRequest(options.Mounts, options.TransitMounts, nsPrefix + path, path, method, list)
                : ClassifyRequest(mounts, transitMounts, nsPrefix + path, path, method, list);
            info.Principal = identity?.Principal.Id;
            info.Namespace = identity?.Principal.Namespace.Value ?? string.Empty;
            if (rateLimiter is not null && !rateLimiter.TryAcquire("vault", identity?.Principal.Id, remote))
            {
                GatewayMetrics.RateLimitRejected("vault");
                logger.LogRateLimited(identity?.Principal.Id ?? "(unauthenticated)", remote);
                context.Response.Headers.RetryAfter = "1";
                await ErrorAsync(context, 429, "request path \"" + path + "\": rate limit quota exceeded").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            if (identity is null)
            {
                logger.LogDenied(remote);
                await ErrorAsync(context, 403, "permission denied").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            if (!string.IsNullOrEmpty(vaultNamespace))
            {
                context.Response.Headers["X-Vault-Namespace"] = vaultNamespace;
            }

            if (nsPrefix.Length > 0)
            {
                logger.LogVaultNamespaceHeader(vaultNamespace!, nsPrefix);
            }

            List<MountEntry> visibleMounts =
            [
                .. mounts.Select(m => new MountEntry(m.Path, "kv", m.Description, "kv_")),
                .. transitMounts.Select(m => new MountEntry(m.Path, "transit", m.Description, "transit_")),
            ];
            GatewayPrincipal principal = identity.Value.Principal;

            if ((path == "auth/token/lookup-self" && method == "GET") || (path == "auth/token/renew-self" && method is "POST" or "PUT"))
            {
                // renew-self answers like lookup-self: tokens are configured, not issued, so there is nothing to renew.
                // Its body (an increment, or none) is not read.
                logger.LogVaultSystemEndpoint(method, path, info.Operation, principal.Id);
                await LookupSelfAsync(context, identity.Value.Entry).ConfigureAwait(false);
            }
            else if (path == "auth/token/renew-self")
            {
                // As Vault: renew-self is an update; no other method is served.
                logger.LogVaultUnsupportedPath(method, path, "(none)", 405, info.Operation);
                await ErrorAsync(context, 405, "unsupported operation").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            }
            else if (path is "sys/mounts" or "sys/internal/ui/mounts" && method == "GET")
            {
                logger.LogVaultSystemEndpoint(method, path, info.Operation, principal.Id);
                await ListMountsAsync(context, visibleMounts, nsPrefix, path == "sys/mounts").ConfigureAwait(false);
            }
            else if ((path.StartsWith("sys/mounts/", StringComparison.Ordinal) || path.StartsWith("sys/internal/ui/mounts/", StringComparison.Ordinal)) && method == "GET")
            {
                bool ui = path.StartsWith("sys/internal/ui/", StringComparison.Ordinal);
                string target = nsPrefix + path[(ui ? "sys/internal/ui/mounts/" : "sys/mounts/").Length..];
                logger.LogVaultSystemEndpoint(method, path, info.Operation, principal.Id);
                await MountInfoAsync(context, visibleMounts, target, ui, principal.Id).ConfigureAwait(false);
            }
            else if (ResolveTransit(mounts, transitMounts, nsPrefix + path) is { } transitTarget)
            {
                // The longest mount prefix among the token's mounts of both types is a Transit mount.
                info.Target = nsPrefix + path;
                if (transit is null)
                {
                    // A host built without the Transit engine: no endpoint serves the mount's paths.
                    string area = transitTarget.PathInMount.Split('/')[0];
                    logger.LogVaultUnsupportedPath(method, nsPrefix + path, transitTarget.Mount.Path, 404, area);
                    await ErrorAsync(context, 404, list ? string.Empty : "unsupported path").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                    return;
                }

                await transit.HandleAsync(context, principal, transitTarget.Mount, transitTarget.PathInMount, method, list, ct).ConfigureAwait(false);
            }
            else
            {
                info.Target = nsPrefix + path;
                await KvAsync(context, new KvRequest(principal, info.Operation, method, list, query), mounts, nsPrefix + path, ct).ConfigureAwait(false);
            }
        }
        catch (GatewayException ex)
        {
            (int status, string message) = ex.Error switch
            {
                GatewayError.PermissionDenied => (403, "permission denied"), // fixed text: Vault-compatible error that clients match on
                GatewayError.ObjectNotFound => (404, string.Empty),
                GatewayError.InvalidRequest or GatewayError.DuplicateName or GatewayError.TooLarge => (400, ex.ProtocolMessage),
                GatewayError.NotSupported => (405, "unsupported operation"), // fixed text: Vault-compatible error that clients match on
                GatewayError.Conflict => (409, "concurrent modification; retry the request"), // fixed text: Vault-compatible error that clients match on
                GatewayError.BackendUnavailable => (503, "backend temporarily unavailable"), // fixed text: Vault-compatible error that clients match on
                _ => (500, "internal error"), // fixed text: Vault-compatible error that clients match on
            };
            logger.LogFailed(ex.Error);
            logger.LogVaultRefused(info.Operation, info.Principal ?? "(unauthenticated)", status, ex.Error.ToString(), ex.Message);
            await ErrorAsync(context, status, message).ConfigureAwait(false);
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogVaultBackendUnavailable(info.Operation, ex.GetType().Name);
            await ErrorAsync(context, 503, "backend temporarily unavailable").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
        }
        catch (JsonException)
        {
            logger.LogVaultInvalidJson(info.Operation);
            await ErrorAsync(context, 400, "failed to parse JSON input").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
        }
        catch (BadHttpRequestException ex)
        {
            logger.LogVaultBodyUnreadable(info.Operation, ex.StatusCode, options.MaxRequestBodySize);
            await ErrorAsync(context, ex.StatusCode, ex.StatusCode == 413 ? VaultMessages.RequestBodyTooLarge.GetValue(MessageLanguages.Protocol) : VaultMessages.BadRequest.GetValue(MessageLanguages.Protocol)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or OverflowException or ArgumentException)
        {
            // A JSON value of an unexpected kind (System.Text.Json.Nodes accessors throw these): a client error. The
            // message is fixed; the exception text could echo the input.
            logger.LogRejectedBody(ex.GetType().Name);
            await TryErrorAsync(context, 400, VaultMessages.InvalidValueInRequestBody.GetValue(MessageLanguages.Protocol)).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Last resort: never answer a failed request with a default 200, and never lose the failure.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            logger.LogUnexpected(ex.GetType().Name);
            await TryErrorAsync(context, 500, "internal error").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
        }
    }

    private static string ClassifyRequest(IEnumerable<KvMount> kvMounts, IEnumerable<TransitMount> transitMounts, string fullPath, string path, string method, bool list)
        => ResolveTransit(kvMounts, transitMounts, fullPath) is { } target
            ? TransitRequestHandler.Classify(target.PathInMount, method, list)
            : Classify(path, method, list);

    private static bool ParseBool(string value) => value is "true" or "1" or "True" or "TRUE" or "t" or "T";

    // A fixed, low-cardinality operation name for metrics and the audit trail (never the secret path itself).
    private static string Classify(string path, string method, bool list)
    {
        if (path == "auth/token/lookup-self")
        {
            return "token-lookup-self";
        }

        if (path == "auth/token/renew-self")
        {
            return "token-renew-self";
        }

        if (path.StartsWith("sys/", StringComparison.Ordinal))
        {
            if (path.StartsWith("sys/internal/ui/mounts", StringComparison.Ordinal))
            {
                return "sys-ui-mounts";
            }

            return path.StartsWith("sys/mounts", StringComparison.Ordinal) ? "sys-mounts" : "sys-other";
        }

        // {mount}/{area}/{path}: the area is the segment KV v2 dispatches on; the mount may contain slashes, so look for it.
        string[] segments = path.Split('/');
        string? area = segments.FirstOrDefault(s => s is "data" or "metadata" or "delete" or "undelete" or "destroy" or "config");
        string verb = method switch
        {
            "GET" or "HEAD" => "read",
            "POST" or "PUT" => "write",
            "PATCH" => "patch",
            "DELETE" => "delete",
            _ => "other",
        };
        return area switch
        {
            _ when list => "kv-list",
            "data" => "kv-data-" + verb,
            "metadata" => "kv-metadata-" + verb,
            "delete" => "kv-delete-versions",
            "undelete" => "kv-undelete",
            "destroy" => "kv-destroy",
            "config" => "kv-config",
            _ => "kv-unknown",
        };
    }

    private static bool TryParseTarget(HttpContext context, out string path, out Dictionary<string, string> query)
    {
        query = new Dictionary<string, string>(StringComparer.Ordinal);
        string raw = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? context.Request.Path.Value ?? string.Empty;
        int q = raw.IndexOf('?', StringComparison.Ordinal);
        string rawPath = q < 0 ? raw : raw[..q];
        if (q >= 0)
        {
            foreach (string pair in raw[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = pair.IndexOf('=', StringComparison.Ordinal);
                string k = Uri.UnescapeDataString(eq < 0 ? pair : pair[..eq]);
                string v = eq < 0 ? string.Empty : Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
                query.TryAdd(k, v);
            }
        }

        path = string.Empty;
        if (!rawPath.StartsWith("/v1/", StringComparison.Ordinal))
        {
            return false;
        }

        string decoded = Uri.UnescapeDataString(rawPath[4..]);
        foreach (string segment in decoded.Split('/'))
        {
            if (segment is "." or ".." || segment.Any(char.IsControl))
            {
                return false;
            }
        }

        path = decoded;
        return true;
    }

    private static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture); // fixed text: date format string

    private static MountEntry? ResolveMountEntry(List<MountEntry> mounts, string path)
    {
        string normalized = path.Trim('/') + "/";
        return mounts.Where(m => normalized.StartsWith(m.Path.Trim('/') + "/", StringComparison.Ordinal))
            .OrderByDescending(m => m.Path.Length)
            .FirstOrDefault();
    }

    // The Transit mount a path falls in, when the longest mount prefix among the KV and Transit mounts is a Transit one,
    // with the rest of the path after the mount.
    private static (TransitMount Mount, string PathInMount)? ResolveTransit(IEnumerable<KvMount> kvMounts, IEnumerable<TransitMount> transitMounts, string path)
    {
        string normalized = path.Trim('/') + "/";
        static bool Covers(string normalized, string mountPath) => normalized.StartsWith(mountPath.Trim('/') + "/", StringComparison.Ordinal);
        TransitMount? match = transitMounts.Where(m => Covers(normalized, m.Path)).OrderByDescending(m => m.Path.Trim('/').Length).FirstOrDefault();
        if (match is null)
        {
            return null;
        }

        int length = match.Path.Trim('/').Length;
        if (kvMounts.Any(m => Covers(normalized, m.Path) && m.Path.Trim('/').Length > length))
        {
            return null;
        }

        string trimmed = path.TrimStart('/');
        return (match, trimmed.Length <= length ? string.Empty : trimmed[(length + 1)..]);
    }

    private static KvMount? ResolveMount(List<KvMount> mounts, string path)
    {
        string normalized = path.Trim('/') + "/";
        return mounts.Where(m => normalized.StartsWith(m.Path.Trim('/') + "/", StringComparison.Ordinal))
            .OrderByDescending(m => m.Path.Length)
            .FirstOrDefault();
    }

    private static void WriteMountObject(Utf8JsonWriter w, MountEntry m, bool includePath)
    {
        w.WriteStartObject();
        WriteMountFields(w, m, includePath);
        w.WriteEndObject();
    }

    private static void WriteMountFields(Utf8JsonWriter w, MountEntry m, bool includePath)
    {
        if (includePath)
        {
            w.WriteString("path", m.Path.Trim('/') + "/");
        }

        w.WriteString("type", m.Type);
        w.WriteString("description", m.Description);
        w.WriteString("accessor", m.AccessorPrefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(m.Path)))[..8]);
        w.WriteStartObject("config");
        w.WriteNumber("default_lease_ttl", 0);
        w.WriteNumber("max_lease_ttl", 0);
        w.WriteBoolean("force_no_cache", false);
        w.WriteEndObject();
        if (m.Type == "kv")
        {
            w.WriteStartObject("options");
            w.WriteString("version", "2");
            w.WriteEndObject();
        }
        else
        {
            // As Vault's Transit mount: no options.
            w.WriteNull("options");
        }

        w.WriteBoolean("local", false);
        w.WriteBoolean("seal_wrap", false);
        w.WriteBoolean("external_entropy_access", false);
    }

    private static void WriteVersionMetadata(Utf8JsonWriter w, KvVersionMetadata v, IReadOnlyDictionary<string, string>? custom)
    {
        w.WriteStartObject();
        w.WriteString("created_time", Time(v.Created));
        WriteCustom(w, custom);
        w.WriteString("deletion_time", v.DeletionTime is { } d ? Time(d) : string.Empty);
        w.WriteBoolean("destroyed", v.Destroyed);
        w.WriteNumber("version", v.Version);
        w.WriteEndObject();
    }

    private static void WriteCustom(Utf8JsonWriter w, IReadOnlyDictionary<string, string>? custom)
    {
        w.WritePropertyName("custom_metadata");
        if (custom is null)
        {
            w.WriteNullValue();
            return;
        }

        w.WriteStartObject();
        foreach ((string k, string v) in custom.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            w.WriteString(k, v);
        }

        w.WriteEndObject();
    }

    private Task<JsonNode?> ReadBodyAsync(HttpContext context, int max) => VaultHttp.ReadBodyAsync(context, max, logger);

    private static int? ReadCas(JsonNode? body)
    {
        JsonNode? cas = Field(Field(body, "options"), "cas");
        if (cas is null)
        {
            return null;
        }

        return cas.GetValueKind() switch
        {
            JsonValueKind.Number => cas.GetValue<int>(),
            JsonValueKind.String when int.TryParse(cas.GetValue<string>(), NumberStyles.None, CultureInfo.InvariantCulture, out int v) => v,
            _ => throw new GatewayException(GatewayError.InvalidRequest, "invalid cas value"), // fixed text: Vault-compatible error that clients match on
        };
    }

    private static List<int> ReadVersions(JsonNode? body)
    {
        JsonNode? versions = Field(body, "versions") ?? throw new GatewayException(GatewayError.InvalidRequest, "no version number provided"); // fixed text: Vault-compatible error that clients match on
        return versions switch
        {
            JsonArray a => [.. a.Select(VersionNumber)],
            _ => [VersionNumber(versions)],
        };
    }

    // A KV version number: a non-negative JSON integer or a numeric string (as Vault accepts).
    private static int VersionNumber(JsonNode? node) => node?.GetValueKind() switch
    {
        JsonValueKind.Number when node.AsValue().TryGetValue(out int n) && n >= 0 => n,
        JsonValueKind.String when int.TryParse(node.GetValue<string>(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) => n,
        _ => throw new GatewayException(GatewayError.InvalidRequest, "invalid version number"), // fixed text: Vault-compatible error that clients match on
    };

    // A field of the request body; the body must be a JSON object when it is present.
    private static JsonNode? Field(JsonNode? body, string name) => body switch
    {
        null => null,
        JsonObject o => o[name],
        _ => throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.BodyMustBeJsonObject.GetValue(c))),
    };

    private static JsonNode? MergePatch(JsonNode? target, JsonNode? patch)
    {
        if (patch is not JsonObject patchObject)
        {
            return patch?.DeepClone();
        }

        JsonObject result = target is JsonObject t ? (JsonObject)t.DeepClone() : [];
        foreach ((string key, JsonNode? value) in patchObject)
        {
            if (value is null)
            {
                result.Remove(key);
            }
            else
            {
                result[key] = MergePatch(result[key], value);
            }
        }

        return result;
    }

    private static Task HealthAsync(HttpContext context)
        => WriteJsonAsync(context, 200, w =>
        {
            w.WriteStartObject();
            w.WriteBoolean("initialized", true);
            w.WriteBoolean("sealed", false);
            w.WriteBoolean("standby", false);
            w.WriteBoolean("performance_standby", false);
            w.WriteString("replication_performance_mode", "disabled");
            w.WriteString("replication_dr_mode", "disabled");
            w.WriteString("version", "KeysGateway " + typeof(VaultRequestHandler).Assembly.GetName().Version?.ToString(3));
            w.WriteNumber("server_time_utc", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            w.WriteEndObject();
        });

    /// <summary>
    /// <c>sys/seal-status</c>, unauthenticated as in Vault (for <c>vault status</c>, <c>bao status</c> and client status
    /// checks). The gateway has no seal and no unseal keys, so it reports only what is true: initialized and unsealed,
    /// with a gateway-specific seal type and zero key shares. It never claims a Shamir or auto-unseal configuration.
    /// </summary>
    private static Task SealStatusAsync(HttpContext context)
        => WriteJsonAsync(context, 200, w =>
        {
            w.WriteStartObject();
            w.WriteString("type", "keysgateway");
            w.WriteBoolean("initialized", true);
            w.WriteBoolean("sealed", false);
            w.WriteNumber("t", 0);
            w.WriteNumber("n", 0);
            w.WriteNumber("progress", 0);
            w.WriteString("nonce", string.Empty);
            w.WriteString("version", "KeysGateway " + typeof(VaultRequestHandler).Assembly.GetName().Version?.ToString(3));
            w.WriteBoolean("migration", false);
            w.WriteBoolean("recovery_seal", false);
            w.WriteEndObject();
        });

    /// <summary>
    /// <c>sys/leader</c>, unauthenticated as in Vault; <c>vault status</c> / <c>bao status</c> read it after the seal
    /// status. The gateway is not a Vault HA cluster, so it answers as a non-HA Vault server does (HashiCorp Vault's
    /// field set; OpenBao returns only <c>ha_enabled</c>).
    /// </summary>
    private static Task LeaderAsync(HttpContext context)
        => WriteJsonAsync(context, 200, w =>
        {
            w.WriteStartObject();
            w.WriteBoolean("ha_enabled", false);
            w.WriteBoolean("is_self", false);
            w.WriteString("active_time", "0001-01-01T00:00:00Z");
            w.WriteString("leader_address", string.Empty);
            w.WriteString("leader_cluster_address", string.Empty);
            w.WriteBoolean("performance_standby", false);
            w.WriteNumber("performance_standby_last_remote_wal", 0);
            w.WriteEndObject();
        });

    private static Task LookupSelfAsync(HttpContext context, VaultTokenEntry entry)
        => EnvelopeAsync(
            context,
            200,
            w =>
            {
                w.WriteStartObject();
                w.WriteString("display_name", entry.Name);
                w.WriteStartArray("policies");
                w.WriteStringValue("default");
                w.WriteEndArray();
                w.WriteNumber("ttl", 0);
                w.WriteBoolean("renewable", false);
                w.WriteString("type", "service");

                // Gateway tokens are configured, not issued: no use limit, no expiry, no parent token.
                w.WriteNumber("num_uses", 0);
                w.WriteNumber("explicit_max_ttl", 0);
                w.WriteNumber("creation_ttl", 0);
                w.WriteNull("expire_time");
                w.WriteBoolean("orphan", true);
                w.WriteNull("meta");
                w.WriteEndObject();
            },
            mountType: "token");

    // A mount inside the namespace prefix; a prefix equal to the whole mount path selects nothing (it would leave no name).
    private static bool InNamespace(MountEntry mount, string nsPrefix)
    {
        const char VaultPathSeparator = '/';
        string path = mount.Path.Trim(VaultPathSeparator) + VaultPathSeparator;
        return nsPrefix.Length == 0 || (path.Length > nsPrefix.Length && path.StartsWith(nsPrefix, StringComparison.Ordinal));
    }

    private static Task ListMountsAsync(HttpContext context, List<MountEntry> mounts, string nsPrefix, bool sysInjector)
    {
        List<MountEntry> visible = [.. mounts.Where(m => InNamespace(m, nsPrefix))];
        void Body(Utf8JsonWriter w)
        {
            w.WriteStartObject();
            foreach (MountEntry m in visible.OrderBy(m => m.Path, StringComparer.Ordinal))
            {
                w.WritePropertyName(m.Path.Trim('/')[nsPrefix.Length..] + "/");
                WriteMountObject(w, m, includePath: false);
            }

            w.WriteEndObject();
        }

        // mount_type as HashiCorp Vault 2.2: "system" for sys/mounts, empty for the UI endpoint.
        return sysInjector
            ? EnvelopeAsync(context, 200, Body, mountType: "system")
            : EnvelopeAsync(context, 200, UiBody, mountType: string.Empty);

        void UiBody(Utf8JsonWriter w)
        {
            w.WriteStartObject();
            w.WritePropertyName("secret");
            Body(w);
            w.WriteEndObject();
        }
    }

    private Task MountInfoAsync(HttpContext context, List<MountEntry> mounts, string target, bool ui, string tokenName)
    {
        MountEntry? mount = ResolveMountEntry(mounts, target);
        if (mount is null)
        {
            logger.LogVaultMountLookupFailed(target, ui ? 403 : 400, tokenName);
            // As OpenBao/Vault: sys/mounts answers 400 for an unknown mount (pg_tde relies on it), while the CLI's
            // preflight sys/internal/ui/mounts answers 403 for any path the token cannot use, whether or not it exists.
            return ui
                ? ErrorAsync(context, 403, $"preflight capability check returned 403, please ensure client's policies grant access to path \"{target.Trim('/')}/\"") // fixed text: Vault-compatible error that clients match on
                : ErrorAsync(context, 400, $"No secret engine mount at {target.Trim('/')}/"); // fixed text: Vault-compatible error that clients match on
        }

        // pg_tde reads data.type and data.options.version. For sys/mounts/{path}, Vault also copies every data field
        // to the top level of the response; sys/internal/ui/mounts/{path} does not (verified against OpenBao 2.7.3).
        return WriteJsonAsync(context, 200, w =>
        {
            w.WriteStartObject();
            w.WriteString("request_id", Guid.NewGuid().ToString());
            w.WriteString("lease_id", string.Empty);
            w.WriteBoolean("renewable", false);
            w.WriteNumber("lease_duration", 0);
            w.WritePropertyName("data");
            WriteMountObject(w, mount, includePath: ui);
            if (!ui)
            {
                WriteMountFields(w, mount, includePath: false);
            }

            w.WriteNull("wrap_info");
            w.WriteNull("warnings");
            w.WriteNull("auth");
            w.WriteString("mount_type", ui ? string.Empty : "system");
            w.WriteEndObject();
        });
    }

    private async Task KvAsync(HttpContext context, KvRequest request, List<KvMount> mounts, string fullPath, CancellationToken ct)
    {
        (GatewayPrincipal principal, string operation, string method, bool list, _) = request;
        KvMount? mount = ResolveMount(mounts, fullPath);
        if (mount is null)
        {
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogVaultNoMount(method, fullPath, principal.Id, string.Join(", ", mounts.Select(m => m.Path)));
            }

            // Unknown mount (or a mount outside the token's scope): Vault answers 403 for paths without a matching policy.
            await ErrorAsync(context, 403, "permission denied").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
            return;
        }

        string rest = fullPath.Trim('/').Length == mount.Path.Trim('/').Length ? string.Empty : fullPath.Trim('/')[(mount.Path.Trim('/').Length + 1)..];
        bool trailingSlash = fullPath.EndsWith('/');
        int slash = rest.IndexOf('/', StringComparison.Ordinal);
        string area = slash < 0 ? rest : rest[..slash];
        string sub = slash < 0 ? string.Empty : rest[(slash + 1)..];
        logger.LogVaultRouted(method, fullPath, operation, mount.Path, mount.Namespace.Value, area, sub);

        switch (area)
        {
            case "config" when sub.Length == 0 && method == "GET":
                await EnvelopeAsync(context, 200, w =>
                {
                    w.WriteStartObject();
                    w.WriteBoolean("cas_required", mount.CasRequired);
                    w.WriteString("delete_version_after", "0s");
                    w.WriteNumber("max_versions", mount.MaxVersions);
                    w.WriteEndObject();
                }).ConfigureAwait(false);
                return;
            case "data" when sub.Length > 0 && !list:
                await DataAsync(context, request, mount, sub, ct).ConfigureAwait(false);
                return;
            case "metadata" when list || (method == "GET" && trailingSlash) || (method == "GET" && sub.Length == 0):
                await ListAsync(context, request, mount, sub, ct).ConfigureAwait(false);
                return;
            case "metadata" when sub.Length > 0:
                await MetadataAsync(context, request, mount, sub, ct).ConfigureAwait(false);
                return;
            case "delete" or "undelete" or "destroy" when sub.Length > 0 && method is "POST" or "PUT":
            {
                List<int> versions = ReadVersions(await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false));
                Task change = area switch
                {
                    "delete" => kv.SoftDeleteAsync(principal, mount, sub, versions, ct),
                    "undelete" => kv.UndeleteAsync(principal, mount, sub, versions, ct),
                    _ => kv.DestroyAsync(principal, mount, sub, versions, ct),
                };
                await change.ConfigureAwait(false);
                context.Response.StatusCode = 204;
                return;
            }

            default:
                // Not a listable or known path (404, as HashiCorp Vault does for LIST on data paths).
                logger.LogVaultUnsupportedPath(method, fullPath, mount.Path, 404, area);
                await ErrorAsync(context, 404, list ? string.Empty : "unsupported path").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
        }
    }

    private async Task DataAsync(HttpContext context, KvRequest request, KvMount mount, string path, CancellationToken ct)
    {
        (GatewayPrincipal principal, string operation, string method, _, Dictionary<string, string> query) = request;
        switch (method)
        {
            case "GET":
            {
                int? version = null;
                if (query.TryGetValue("version", out string? vs))
                {
                    version = int.TryParse(vs, NumberStyles.None, CultureInfo.InvariantCulture, out int v)
                        ? v
                        : throw new GatewayException(GatewayError.InvalidRequest, "invalid version number"); // fixed text: Vault-compatible error that clients match on
                }

                using KvReadResult? result = await kv.ReadAsync(principal, mount, path, version, ct).ConfigureAwait(false);
                if (result?.Data is null)
                {
                    logger.LogVaultNotFound(operation, path, mount.Path);
                }

                if (result is null)
                {
                    await ErrorAsync(context, 404, string.Empty).ConfigureAwait(false);
                    return;
                }

                // Deleted or destroyed versions: 404 with the full envelope, data.data = null (as Vault).
                byte[]? json = result.Data?.Span.ToArray();
                try
                {
                    await EnvelopeAsync(context, json is null ? 404 : 200, w =>
                    {
                        w.WriteStartObject();
                        w.WritePropertyName("data");
                        if (json is null)
                        {
                            w.WriteNullValue();
                        }
                        else
                        {
                            w.WriteRawValue(json, skipInputValidation: false);
                        }

                        w.WritePropertyName("metadata");
                        WriteVersionMetadata(w, result.Version, result.CustomMetadata);
                        w.WriteEndObject();
                    }).ConfigureAwait(false);
                }
                finally
                {
                    if (json is not null)
                    {
                        CryptographicOperations.ZeroMemory(json);
                    }
                }

                return;
            }

            case "POST" or "PUT":
            {
                JsonNode? body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                if (Field(body, "data") is not JsonObject data)
                {
                    throw new GatewayException(GatewayError.InvalidRequest, "no data provided"); // fixed text: Vault-compatible error that clients match on
                }

                await WriteVersionAsync(context, principal, mount, path, data, ReadCas(body), ct).ConfigureAwait(false);
                return;
            }

            case "PATCH":
            {
                if (!string.Equals(context.Request.ContentType?.Split(';')[0].Trim(), "application/merge-patch+json", StringComparison.OrdinalIgnoreCase))
                {
                    logger.LogVaultMergePatchRequired(path, context.Request.ContentType ?? "-", "application/merge-patch+json");
                    await ErrorAsync(context, 415, VaultMessages.PatchRequiresMergePatch.GetValue(MessageLanguages.Protocol)).ConfigureAwait(false);
                    return;
                }

                JsonNode? body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                if (Field(body, "data") is not JsonObject patch)
                {
                    throw new GatewayException(GatewayError.InvalidRequest, "no data provided"); // fixed text: Vault-compatible error that clients match on
                }

                using KvReadResult? current = await kv.ReadAsync(principal, mount, path, null, ct).ConfigureAwait(false);
                if (current?.Data is null)
                {
                    logger.LogVaultNotFound(operation, path, mount.Path);
                    await ErrorAsync(context, 404, string.Empty).ConfigureAwait(false);
                    return;
                }

                JsonNode? existing = JsonNode.Parse(current.Data.Span);
                JsonObject merged = MergePatch(existing, patch) as JsonObject ?? [];
                await WriteVersionAsync(context, principal, mount, path, merged, ReadCas(body) ?? current.Version.Version, ct).ConfigureAwait(false);
                return;
            }

            case "DELETE":
                await kv.SoftDeleteAsync(principal, mount, path, [], ct).ConfigureAwait(false);
                context.Response.StatusCode = 204;
                return;
            default:
                logger.LogVaultUnsupportedPath(method, path, mount.Path, 405, operation);
                await ErrorAsync(context, 405, "unsupported operation").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
        }
    }

    private async Task WriteVersionAsync(HttpContext context, GatewayPrincipal principal, KvMount mount, string path, JsonObject data, int? cas, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(data.ToJsonString());
        try
        {
            KvVersionMetadata written = await kv.WriteAsync(principal, mount, path, bytes, cas, ct).ConfigureAwait(false);
            await EnvelopeAsync(context, 200, w => WriteVersionMetadata(w, written, null)).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private async Task ListAsync(HttpContext context, KvRequest request, KvMount mount, string folder, CancellationToken ct)
    {
        IReadOnlyList<string> keys = await kv.ListAsync(request.Principal, mount, folder.Trim('/'), ct).ConfigureAwait(false);
        if (keys.Count == 0)
        {
            logger.LogVaultNotFound(request.Operation, folder, mount.Path);
            await ErrorAsync(context, 404, string.Empty).ConfigureAwait(false); // Vault: an empty list is 404
            return;
        }

        await EnvelopeAsync(context, 200, w =>
        {
            w.WriteStartObject();
            w.WriteStartArray("keys");
            foreach (string key in keys)
            {
                w.WriteStringValue(key);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }).ConfigureAwait(false);
    }

    private async Task MetadataAsync(HttpContext context, KvRequest request, KvMount mount, string path, CancellationToken ct)
    {
        (GatewayPrincipal principal, string operation, string method, _, _) = request;
        switch (method)
        {
            case "GET":
            {
                KvSecretMetadata? meta = await kv.GetMetadataAsync(principal, mount, path, ct).ConfigureAwait(false);
                if (meta is null)
                {
                    logger.LogVaultNotFound(operation, path, mount.Path);
                    await ErrorAsync(context, 404, string.Empty).ConfigureAwait(false);
                    return;
                }

                await EnvelopeAsync(context, 200, w =>
                {
                    w.WriteStartObject();
                    w.WriteBoolean("cas_required", meta.CasRequired);
                    w.WriteString("created_time", Time(meta.Created));
                    w.WriteNumber("current_version", meta.CurrentVersion);
                    WriteCustom(w, meta.CustomMetadata);
                    w.WriteString("delete_version_after", "0s");
                    w.WriteNumber("max_versions", meta.MaxVersions);
                    w.WriteNumber("oldest_version", meta.OldestVersion);
                    w.WriteString("updated_time", Time(meta.Updated));
                    w.WriteStartObject("versions");
                    foreach (KvVersionMetadata v in meta.Versions)
                    {
                        w.WriteStartObject(v.Version.ToString(CultureInfo.InvariantCulture));
                        w.WriteString("created_time", Time(v.Created));
                        w.WriteString("deletion_time", v.DeletionTime is { } d ? Time(d) : string.Empty);
                        w.WriteBoolean("destroyed", v.Destroyed);
                        w.WriteEndObject();
                    }

                    w.WriteEndObject();
                    w.WriteEndObject();
                }).ConfigureAwait(false);
                return;
            }

            case "POST" or "PUT":
            {
                JsonNode? body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                int? maxVersions = Field(body, "max_versions") is { } mv ? VersionNumber(mv) : null;
                bool? casRequired = Field(body, "cas_required") switch
                {
                    null => null,
                    JsonValue b when b.GetValueKind() is JsonValueKind.True or JsonValueKind.False => b.GetValue<bool>(),
                    _ => throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.CasRequiredMustBeBoolean.GetValue(c))),
                };
                Dictionary<string, string>? custom = Field(body, "custom_metadata") switch
                {
                    null => null,
                    JsonObject c when c.All(p => p.Value is null || p.Value.GetValueKind() == JsonValueKind.String)
                        => c.ToDictionary(p => p.Key, p => p.Value?.GetValue<string>() ?? string.Empty, StringComparer.Ordinal),
                    _ => throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.CustomMetadataMustBeStrings.GetValue(c))),
                };
                await kv.UpdateMetadataAsync(principal, mount, path, maxVersions, casRequired, custom, ct).ConfigureAwait(false);
                context.Response.StatusCode = 204;
                return;
            }

            case "DELETE":
                await kv.DeleteMetadataAsync(principal, mount, path, ct).ConfigureAwait(false);
                context.Response.StatusCode = 204;
                return;
            default:
                logger.LogVaultUnsupportedPath(method, path, mount.Path, 405, operation);
                await ErrorAsync(context, 405, "unsupported operation").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
        }
    }

    /// <summary>The authenticated parts of a KV request that every KV endpoint needs.</summary>
    /// <param name="Principal">The principal.</param>
    /// <param name="Operation">The operation name, for the log.</param>
    /// <param name="Method">The HTTP method, upper case.</param>
    /// <param name="List">Whether the request lists keys.</param>
    /// <param name="Query">The query parameters.</param>
    private sealed record KvRequest(GatewayPrincipal Principal, string Operation, string Method, bool List, Dictionary<string, string> Query);

    /// <summary>A mount of either type, as <c>sys/mounts</c> reports it.</summary>
    /// <param name="Path">The mount path.</param>
    /// <param name="Type">The reported mount type: <c>kv</c> or <c>transit</c>.</param>
    /// <param name="Description">The description.</param>
    /// <param name="AccessorPrefix">The prefix of the reported accessor.</param>
    private sealed record MountEntry(string Path, string Type, string Description, string AccessorPrefix);

    /// <summary>What one request was about, filled in while it is handled.</summary>
    private sealed class RequestInfo
    {
        public string Operation { get; set; } = "unknown";

        public string Method { get; set; } = string.Empty;

        public string Path { get; set; } = string.Empty;

        public string? Principal { get; set; }

        public string Namespace { get; set; } = string.Empty;

        public string Target { get; set; } = string.Empty;

        public bool Probe { get; set; }
    }
}
