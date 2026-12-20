using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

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
    // Audit events and warnings have a throttle each, so that each gets its own bound on clients per interval.
    private readonly RefusalThrottle refusals = new(TimeSpan.FromSeconds(10));
    private readonly RefusalThrottle warnings = new(TimeSpan.FromSeconds(10));

    private readonly KvService kv;
    private readonly TransitRequestHandler? transit;
    private readonly VaultTokenAuthenticator authenticator;
    private readonly VaultApiOptions options;
    private readonly ILogger<VaultRequestHandler> logger;
    private readonly RequestAudit? audit;
    private readonly PrincipalRateLimiter? rateLimiter;

    // The requests in progress per token, for the per-token concurrency limit; tokens without requests are removed.
    private readonly Dictionary<string, int> inProgress = new(StringComparer.Ordinal);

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

    /// <summary>Sets how long refusals of one client are only counted after a recorded one (10 seconds); for tests.</summary>
    internal TimeSpan RefusalInterval
    {
        get => refusals.Interval;
        init => (refusals, warnings) = (new RefusalThrottle(value), new RefusalThrottle(value));
    }

    /// <summary>Handles one request, and records its metric and audit event.</summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A task.</returns>
    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        long started = Stopwatch.GetTimestamp();
        RequestInfo info = new();
        bool completed = false;
        try
        {
            await HandleCoreAsync(context, info).ConfigureAwait(false);
            completed = true;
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

            string detail = status.ToString(CultureInfo.InvariantCulture);
            if (context.Features.Get<HandlerOutcome>() is { } handled)
            {
                // The handler knows better than the status, which the client may have chosen.
                (outcome, detail) = (handled.Outcome, handled.Detail);
            }

            // A client that went away before its answer was produced is not audited as a success: the request may not have
            // taken effect. One that went away once the handler had finished and its answer had started (a reset after a
            // decrypt's plaintext was sent) is audited by what was done.
            if (context.RequestAborted.IsCancellationRequested && !(completed && context.Response.HasStarted))
            {
                outcome = RequestOutcome.Cancelled;
            }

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

                // Rate-limited requests and refusals without a valid token are recorded once per client and 10 seconds,
                // with the number left out since the last record.
                bool record = true;
                if (outcome == RequestOutcome.RateLimited || info.Principal is null)
                {
                    string client = info.Principal ?? ClientAddress.Key(context.Connection.RemoteIpAddress);
                    RefusalSubject subject = new(info.Principal ?? "(unauthenticated)", client, info.Namespace, info.Operation, outcome);
                    record = refusals.TryRecord(outcome + "|" + client, subject, out int suppressed, out bool overflow);
                    if (suppressed > 0 && overflow)
                    {
                        // The count belongs to many clients, not to this one: it gets an event of its own.
                        RecordSuppressed(subject, suppressed, overflow: true);
                    }
                    else if (suppressed > 0)
                    {
                        detail += " suppressed=" + suppressed.ToString(CultureInfo.InvariantCulture); // fixed text: machine-readable audit value
                    }
                }

                if (record)
                {
                    audit?.Record("vault", info.Principal ?? "(unauthenticated)", remote, info.Namespace, info.Operation, info.Target, outcome, detail);
                }
            }

            // A burst of refusals followed by silence is reported once its 10 seconds are over, with the next request of
            // any client, rather than only with the next refusal of the same client.
            foreach ((object subject, int count, bool overflow) in refusals.TakeEnded())
            {
                RecordSuppressed((RefusalSubject)subject, count, overflow);
            }

            _ = warnings.TakeEnded(); // the warnings report their counts themselves; this forgets the keys whose interval is over
        }
    }

    // Records the number of refusals the throttle left out, as an audit event of its own.
    private void RecordSuppressed(RefusalSubject s, int count, bool overflow) => audit?.Record(
        "vault",
        overflow ? RefusalThrottle.ManyClients : s.Principal,
        overflow ? RefusalThrottle.ManyClients : s.Client,
        overflow ? string.Empty : s.Namespace,
        s.Operation,
        string.Empty,
        s.Outcome,
        "suppressed=" + count.ToString(CultureInfo.InvariantCulture)); // fixed text: machine-readable audit value

    // What the audit reports for refusals of one client that the throttle left out.
    private sealed record RefusalSubject(string Principal, string Client, string Namespace, string Operation, string Outcome);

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

                // An invalid path is refused before the token is read, but not before the rate limit.
                if (rateLimiter is not null && !rateLimiter.TryAcquire("vault", null, remote))
                {
                    GatewayMetrics.RateLimitRejected("vault");
                    context.Response.Headers.RetryAfter = "1";
                    await ErrorAsync(context, 429, "rate limit quota exceeded").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                    return;
                }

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

            // The operation class depends on the mount the path falls in, as the request is routed (a KV mount named
            // "data" or "x/config", or a Transit mount): among the token's own mounts once it is known (the same path can
            // be a mount of another type in another namespace), else among all configured mounts.
            info.Operation = identity is null
                ? ClassifyRequest(options.Mounts, options.TransitMounts, nsPrefix, path, method, list)
                : ClassifyRequest(mounts, transitMounts, nsPrefix, path, method, list);
            info.Principal = identity?.Principal.Id;
            info.Namespace = identity?.Principal.Namespace.Value ?? string.Empty;
            if (rateLimiter is not null && !rateLimiter.TryAcquire("vault", identity?.Principal.Id, remote))
            {
                GatewayMetrics.RateLimitRejected("vault");
                if (warnings.TryRecord("warning|" + (identity?.Principal.Id ?? ClientAddress.Key(remote)), out _))
                {
                    logger.LogRateLimited(identity?.Principal.Id ?? "(unauthenticated)", remote);
                }

                context.Response.Headers.RetryAfter = "1";
                await ErrorAsync(context, 429, "request path \"" + path + "\": rate limit quota exceeded").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            if (identity is null)
            {
                if (warnings.TryRecord("warning|denied|" + ClientAddress.Key(remote), out _))
                {
                    logger.LogDenied(remote);
                }

                await ErrorAsync(context, 403, "permission denied").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            // Each request holds a body buffer and a backend call: bound how many one token may have in progress, so
            // that one client cannot take the memory and the backend capacity of all.
            string principalId = identity.Value.Principal.Id;
            if (!TryEnter(principalId))
            {
                GatewayMetrics.RateLimitRejected("vault");
                if (warnings.TryRecord("warning|busy|" + principalId, out int suppressed))
                {
                    logger.LogVaultTokenBusy(principalId, remote, options.MaxConcurrentRequestsPerToken, suppressed);
                }

                context.Response.Headers.RetryAfter = "1";
                await ErrorAsync(context, 429, "request path \"" + path + "\": rate limit quota exceeded").ConfigureAwait(false); // fixed text: Vault-compatible error that clients match on
                return;
            }

            try
            {
                AuthenticatedRequest request = new(identity.Value.Principal, identity.Value.Entry, mounts, transitMounts, method, list, query, path, vaultNamespace, nsPrefix);
                await HandleAuthenticatedAsync(context, info, request, ct).ConfigureAwait(false);
            }
            finally
            {
                Exit(principalId);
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
            // A JSON value of an unexpected kind (JsonElement accessors throw these): a client error. The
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

    // The part of a request after the token is accepted and one of its concurrency slots is taken.
    private async Task HandleAuthenticatedAsync(HttpContext context, RequestInfo info, AuthenticatedRequest request, CancellationToken ct)
    {
        (GatewayPrincipal principal, VaultTokenEntry entry, List<KvMount> mounts, List<TransitMount> transitMounts, string method, bool list, Dictionary<string, string> query, string path, string? vaultNamespace, string nsPrefix) = request;

        // Response wrapping is not implemented: answering with the plain secret (a KV value, a Transit plaintext or data
        // key) where the client asked for a single-use wrapping token would hand it to whoever reads the client's output.
        if (context.Request.Headers.ContainsKey("X-Vault-Wrap-TTL") || context.Request.Headers.ContainsKey("X-Vault-Wrap-Format"))
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.ResponseWrappingNotSupported.GetValue(c)));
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

        if ((path == "auth/token/lookup-self" && method == "GET") || (path == "auth/token/renew-self" && method is "POST" or "PUT"))
        {
            // renew-self answers like lookup-self: tokens are configured, not issued, so there is nothing to renew.
            // Its body (an increment, or none) is not read.
            logger.LogVaultSystemEndpoint(method, path, info.Operation, principal.Id);
            await LookupSelfAsync(context, entry).ConfigureAwait(false);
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
            await KvAsync(context, info, new KvRequest(principal, info.Operation, method, list, query), mounts, nsPrefix + path, ct).ConfigureAwait(false);
        }
    }

    // Takes one of the token's concurrency slots.
    private bool TryEnter(string principal)
    {
        lock (inProgress)
        {
            inProgress.TryGetValue(principal, out int count);
            if (count >= options.MaxConcurrentRequestsPerToken)
            {
                return false;
            }

            inProgress[principal] = count + 1;
            return true;
        }
    }

    // Gives back a slot taken by TryEnter.
    private void Exit(string principal)
    {
        lock (inProgress)
        {
            if (inProgress.TryGetValue(principal, out int count) && count > 1)
            {
                inProgress[principal] = count - 1;
            }
            else
            {
                inProgress.Remove(principal);
            }
        }
    }

    private static string ClassifyRequest(IEnumerable<KvMount> kvMounts, IEnumerable<TransitMount> transitMounts, string nsPrefix, string path, string method, bool list)
        => ResolveTransit(kvMounts, transitMounts, nsPrefix + path) is { } target
            ? TransitRequestHandler.Classify(target.PathInMount, method, list)
            : Classify(path, method, list, kvMounts, nsPrefix);

    private static bool ParseBool(string value) => value is "true" or "1" or "True" or "TRUE" or "t" or "T";

    // A fixed, low-cardinality operation name for metrics and the audit trail (never the secret path itself). A KV
    // path is classified by the segment after its mount (the longest configured mount that prefixes it), as it is
    // routed: a mount may itself contain "data" or "config" segments.
    private static string Classify(string path, string method, bool list, IEnumerable<KvMount> mounts, string nsPrefix)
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

        string fullPath = nsPrefix + path;
        return ResolveMount(mounts, fullPath) is { } mount ? KvOperation(MountArea(fullPath, mount).Area, method, list) : "kv-unknown";
    }

    // The operation name of a KV request by the segment after the mount that it dispatches on.
    private static string KvOperation(string area, string method, bool list)
    {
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

    // {mount}/{area}/{sub}: the segment after the mount, and the path after it.
    private static (string Area, string Sub) MountArea(string fullPath, KvMount mount)
    {
        string trimmed = fullPath.Trim('/');
        string mountPath = mount.Path.Trim('/');
        string rest = trimmed.Length == mountPath.Length ? string.Empty : trimmed[(mountPath.Length + 1)..];
        int slash = rest.IndexOf('/', StringComparison.Ordinal);
        return slash < 0 ? (rest, string.Empty) : (rest[..slash], rest[(slash + 1)..]);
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

    private static KvMount? ResolveMount(IEnumerable<KvMount> mounts, string path)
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

    private async Task<RequestBody> ReadBodyAsync(HttpContext context, int max)
    {
        ZeroingBufferWriter? buffer = await ReadBufferAsync(context, max).ConfigureAwait(false);
        try
        {
            // A JsonDocument reads the zeroed buffer in place; a JsonNode would copy every value into strings that
            // cannot be zeroed.
            int length = buffer.WrittenCount;
            RequestBody body = new(buffer, length == 0 ? null : JsonDocument.Parse(buffer.WrittenMemory, new JsonDocumentOptions { MaxDepth = 32 }));
            buffer = null; // the body owns it now
            if (logger.IsEnabled(LogLevel.Trace))
            {
                // Field names only; of data (the secret), only the number of fields.
                JsonElement? fields = body.Root is { ValueKind: JsonValueKind.Object } root ? root : null;
                logger.LogVaultBody(
                    length,
                    fields is { } f ? string.Join(", ", f.EnumerateObject().Select(p => p.Name)) : string.Empty,
                    fields is { } o && o.TryGetProperty("data", out JsonElement data) && data.ValueKind == JsonValueKind.Object ? data.EnumerateObject().Count() : -1);
            }

            return body;
        }
        finally
        {
            buffer?.Dispose();
        }
    }

    private static int? ReadCas(JsonElement? body)
    {
        if (Field(Field(body, "options"), "cas") is not { } cas)
        {
            return null;
        }

        return cas.ValueKind switch
        {
            JsonValueKind.Number => cas.GetInt32(),
            JsonValueKind.String when int.TryParse(cas.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out int v) => v,
            _ => throw new GatewayException(GatewayError.InvalidRequest, "invalid cas value"), // fixed text: Vault-compatible error that clients match on
        };
    }

    private static List<int> ReadVersions(JsonElement? body)
    {
        JsonElement versions = Field(body, "versions") ?? throw new GatewayException(GatewayError.InvalidRequest, "no version number provided"); // fixed text: Vault-compatible error that clients match on
        List<int> list = versions.ValueKind == JsonValueKind.Array ? [.. versions.EnumerateArray().Select(VersionNumber)] : [VersionNumber(versions)];

        // An empty list would act on the latest version; Vault refuses it.
        return list.Count > 0 ? list : throw new GatewayException(GatewayError.InvalidRequest, "no version number provided"); // fixed text: Vault-compatible error that clients match on
    }

    // A KV version number: a non-negative JSON integer or a numeric string (as Vault accepts).
    private static int VersionNumber(JsonElement node) => node.ValueKind switch
    {
        JsonValueKind.Number when node.TryGetInt32(out int n) && n >= 0 => n,
        JsonValueKind.String when int.TryParse(node.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) => n,
        _ => throw new GatewayException(GatewayError.InvalidRequest, "invalid version number"), // fixed text: Vault-compatible error that clients match on
    };

    // An absent field, or a Vault duration of zero ("0s", "0", 0): the only delete_version_after the gateway applies.
    private static bool IsZeroDuration(JsonElement? node) => node?.ValueKind switch
    {
        null or JsonValueKind.Null => true,
        JsonValueKind.Number => node.Value.TryGetInt64(out long n) && n == 0,
        JsonValueKind.String => node.Value.GetString()!.Trim() is "0" or "0s" or "0m" or "0h" or "",
        _ => false,
    };

    // A field of the request body; the body must be a JSON object when it is present. A JSON null counts as absent.
    private static JsonElement? Field(JsonElement? body, string name)
    {
        if (body is not { } value || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.BodyMustBeJsonObject.GetValue(c)));
        }

        return value.TryGetProperty(name, out JsonElement field) && field.ValueKind != JsonValueKind.Null ? field : null;
    }

    // Writes JSON into a zeroed buffer.
    private static void WriteJson(ZeroingBufferWriter buffer, Action<Utf8JsonWriter> write)
    {
        using Utf8JsonWriter writer = new(buffer, WriterOptions);
        write(writer);
        writer.Flush();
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

    private async Task KvAsync(HttpContext context, RequestInfo info, KvRequest request, List<KvMount> mounts, string fullPath, CancellationToken ct)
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

        bool trailingSlash = fullPath.EndsWith('/');
        (string area, string sub) = MountArea(fullPath, mount);

        // The token's mounts decide the routing, so they decide the operation name too.
        operation = info.Operation = KvOperation(area, method, list);
        request = request with { Operation = operation };
        logger.LogVaultRouted(method, fullPath, operation, mount.Path, mount.Namespace.Value, area, sub);

        switch (area)
        {
            case "config" when sub.Length == 0 && method == "GET":
                // The mount's settings are metadata: the token needs the same permission as for a secret's metadata.
                kv.AuthorizeMountConfig(principal, mount);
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
                RequireBeforeBody(request, mount, sub, area == "destroy" ? GatewayPermissions.Destroy : GatewayPermissions.Lifecycle);
                List<int> versions;
                using (RequestBody body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false))
                {
                    versions = ReadVersions(body.Root);
                }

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

                // Deleted or destroyed versions: 404 with the full envelope, data.data = null (as Vault). The data is
                // written from the zeroed material straight into the zeroed response buffer.
                KeyMaterial? data = result.Data;
                await EnvelopeAsync(context, data is null ? 404 : 200, w =>
                {
                    w.WriteStartObject();
                    w.WritePropertyName("data");
                    if (data is null)
                    {
                        w.WriteNullValue();
                    }
                    else
                    {
                        w.WriteRawValue(data.Span, skipInputValidation: false);
                    }

                    w.WritePropertyName("metadata");
                    WriteVersionMetadata(w, result.Version, result.CustomMetadata);
                    w.WriteEndObject();
                }).ConfigureAwait(false);
                return;
            }

            case "POST" or "PUT":
            {
                RequireBeforeBody(request, mount, path, GatewayPermissions.Create);
                using RequestBody body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                if (Field(body.Root, "data") is not { ValueKind: JsonValueKind.Object } data)
                {
                    throw new GatewayException(GatewayError.InvalidRequest, "no data provided"); // fixed text: Vault-compatible error that clients match on
                }

                int? cas = ReadCas(body.Root);
                using ZeroingBufferWriter json = new();
                WriteJson(json, w => CanonicalJson.Write(w, data));
                await WriteVersionAsync(context, principal, mount, path, json.WrittenMemory, cas, cas is not null, ct).ConfigureAwait(false);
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

                // A patch reads the current version and writes a new one: it needs both permissions.
                RequireBeforeBody(request, mount, path, GatewayPermissions.Read | GatewayPermissions.Create);
                using RequestBody body = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                if (Field(body.Root, "data") is not { ValueKind: JsonValueKind.Object } patch)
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

                // Without options.cas the patch is applied atomically against the version read above, but that value
                // does not satisfy cas_required (on the mount or the secret): the client must name the version.
                int? cas = ReadCas(body.Root);
                using JsonDocument existing = JsonDocument.Parse(current.Data.Memory);
                using ZeroingBufferWriter merged = new();
                WriteJson(merged, w => CanonicalJson.WriteMerged(w, existing.RootElement, patch));
                await WriteVersionAsync(context, principal, mount, path, merged.WrittenMemory, cas ?? current.Version.Version, cas is not null, ct).ConfigureAwait(false);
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

    // The data is the compact JSON in a zeroed buffer that the caller owns.
    private async Task WriteVersionAsync(HttpContext context, GatewayPrincipal principal, KvMount mount, string path, ReadOnlyMemory<byte> data, int? cas, bool casFromClient, CancellationToken ct)
    {
        KvVersionMetadata written = cas is { } value
            ? await kv.WriteAsync(principal, mount, path, data, value, casFromClient, ct).ConfigureAwait(false)
            : await kv.WriteAsync(principal, mount, path, data, null, ct).ConfigureAwait(false);
        await EnvelopeAsync(context, 200, w => WriteVersionMetadata(w, written, null)).ConfigureAwait(false);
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
                RequireBeforeBody(request, mount, path, GatewayPermissions.ModifyAttributes);
                using RequestBody received = await ReadBodyAsync(context, options.MaxRequestBodySize).ConfigureAwait(false);
                JsonElement? body = received.Root;
                int? maxVersions = Field(body, "max_versions") is { } mv ? VersionNumber(mv) : null;
                bool? casRequired = Field(body, "cas_required") switch
                {
                    null => null,
                    { ValueKind: JsonValueKind.True or JsonValueKind.False } b => b.GetBoolean(),
                    _ => throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.CasRequiredMustBeBoolean.GetValue(c))),
                };
                if (!IsZeroDuration(Field(body, "delete_version_after")))
                {
                    // Automatic deletion of versions is not implemented; accepting a value would be a silent no-op.
                    throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.DeleteVersionAfterNotSupported.GetValue(c)));
                }

                Dictionary<string, string>? custom = Field(body, "custom_metadata") is not { } given
                    ? null
                    : CustomMetadata(given) ?? throw new GatewayException(GatewayError.InvalidRequest, new LocalizedMessage(c => VaultMessages.CustomMetadataMustBeStrings.GetValue(c)));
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

    // The service checks the same permission; checking it here refuses the request before its body is read, so a token
    // without the permission cannot make the gateway read and parse a body. The permission depends only on the endpoint
    // and the method, and the token's mounts are all in its namespace.
    private void RequireBeforeBody(KvRequest request, KvMount mount, string path, GatewayPermissions required)
    {
        GatewayPermissions missing = required & ~request.Principal.Permissions;
        if (missing == GatewayPermissions.None)
        {
            return;
        }

        logger.LogVaultKvAccessRefused(request.Operation, mount.Path, path, request.Principal.Id, missing.ToString());
        throw new GatewayException(GatewayError.PermissionDenied, "permission denied"); // fixed text: Vault-compatible error that clients match on
    }

    // Custom metadata: an object of strings (a null counts as empty; for a repeated name the last one wins), or null.
    private static Dictionary<string, string>? CustomMetadata(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        Dictionary<string, string> custom = new(StringComparer.Ordinal);
        foreach (JsonProperty p in value.EnumerateObject())
        {
            if (p.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
            {
                return null;
            }

            custom[p.Name] = p.Value.GetString() ?? string.Empty;
        }

        return custom;
    }

    /// <summary>A request body: the zeroed buffer it was read into and the document that reads it in place.</summary>
    private sealed class RequestBody(ZeroingBufferWriter buffer, JsonDocument? document) : IDisposable
    {
        /// <summary>Gets the root value, or <see langword="null"/> for an empty body.</summary>
        public JsonElement? Root => document?.RootElement;

        /// <summary>Releases the document and zeroes the buffer.</summary>
        public void Dispose()
        {
            document?.Dispose();
            buffer.Dispose();
        }
    }

    /// <summary>The authenticated parts of a KV request that every KV endpoint needs.</summary>
    /// <param name="Principal">The principal.</param>
    /// <param name="Operation">The operation name, for the log.</param>
    /// <param name="Method">The HTTP method, upper case.</param>
    /// <param name="List">Whether the request lists keys.</param>
    /// <param name="Query">The query parameters.</param>
    private sealed record KvRequest(GatewayPrincipal Principal, string Operation, string Method, bool List, Dictionary<string, string> Query);

    /// <summary>A request whose token was accepted, as it is routed.</summary>
    /// <param name="Principal">The principal.</param>
    /// <param name="Entry">The token's configuration entry.</param>
    /// <param name="Mounts">The token's KV mounts.</param>
    /// <param name="TransitMounts">The token's Transit mounts.</param>
    /// <param name="Method">The HTTP method, upper case.</param>
    /// <param name="List">Whether the request lists keys.</param>
    /// <param name="Query">The query parameters.</param>
    /// <param name="Path">The decoded path after <c>/v1/</c>.</param>
    /// <param name="VaultNamespace">The <c>X-Vault-Namespace</c> header, if any.</param>
    /// <param name="NsPrefix">The namespace prefix put before the path for mount resolution.</param>
    private sealed record AuthenticatedRequest(
        GatewayPrincipal Principal,
        VaultTokenEntry Entry,
        List<KvMount> Mounts,
        List<TransitMount> TransitMounts,
        string Method,
        bool List,
        Dictionary<string, string> Query,
        string Path,
        string? VaultNamespace,
        string NsPrefix);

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
