using System.Diagnostics;
using System.Security.Cryptography;

using KeysGateway.Core;
using KeysGateway.Core.Diagnostics;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;

// Helpers are ordered by the message flow.
#pragma warning disable SA1204

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Processes KMIP request messages into response messages, independent of the transport.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Versions 1.0–1.4 and 2.0 are supported. The response uses the request's version; an unknown higher minor
/// version is answered with the highest supported minor of the same major version.</item>
/// <item>Batch items are processed in order. Batch Error Continuation Option Stop (default) and Continue are
/// supported; Undo is refused. After a failure with Stop, unprocessed items are not returned.</item>
/// <item>Asynchronous requests, header authentication credentials, and critical message extensions are refused with
/// a proper error, never silently ignored.</item>
/// <item>Clients whose certificate matched no client rule get Permission Denied for every batch item.</item>
/// </list>
/// </remarks>
public sealed partial class KmipEngine
{
    private static readonly KmipVersion[] Supported = [new(1, 0), new(1, 1), new(1, 2), new(1, 3), new(1, 4), new(2, 0)];

    /// <summary>Request-payload structures that exist only in KMIP 1.x.</summary>
    private static readonly HashSet<KmipTag> V1OnlyPayloadTags =
    [
        KmipTag.TemplateAttribute, KmipTag.CommonTemplateAttribute, KmipTag.PrivateKeyTemplateAttribute, KmipTag.PublicKeyTemplateAttribute,
        KmipTag.Attribute, KmipTag.AttributeName, KmipTag.AttributeIndex,
    ];

    /// <summary>Request-payload structures that exist only in KMIP 2.x.</summary>
    private static readonly HashSet<KmipTag> V2OnlyPayloadTags =
    [
        KmipTag.Attributes, KmipTag.CommonAttributes, KmipTag.PrivateKeyAttributes, KmipTag.PublicKeyAttributes,
        KmipTag.AttributeReference, KmipTag.CurrentAttribute, KmipTag.NewAttribute, KmipTag.ProtectionStorageMasks,
        KmipTag.CommonProtectionStorageMasks, KmipTag.PrivateProtectionStorageMasks, KmipTag.PublicProtectionStorageMasks,
    ];

    private readonly Dictionary<KmipOperation, IKmipOperationHandler> handlers;
    private readonly TtlvReaderOptions readerOptions;
    private readonly TimeProvider time;
    private readonly ILogger<KmipEngine> logger;
    private readonly RequestAudit? audit;
    private readonly PrincipalRateLimiter? rateLimiter;

    /// <summary>Initializes a new instance of the <see cref="KmipEngine"/> class.</summary>
    /// <param name="handlers">The operation handlers.</param>
    /// <param name="readerOptions">TTLV decoding limits.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="logger">The logger.</param>
    /// <param name="audit">Records one audit event per batch item, or <see langword="null"/> for none.</param>
    /// <param name="rateLimiter">The per-principal rate limit, or <see langword="null"/> for none.</param>
    public KmipEngine(
        IEnumerable<IKmipOperationHandler> handlers,
        TtlvReaderOptions readerOptions,
        TimeProvider time,
        ILogger<KmipEngine> logger,
        RequestAudit? audit = null,
        PrincipalRateLimiter? rateLimiter = null)
    {
        this.handlers = handlers.ToDictionary(h => h.Operation);
        this.readerOptions = readerOptions;
        this.time = time;
        this.logger = logger;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
    }

    /// <summary>Gets the most batch items one request may carry (default 64); larger requests are refused.</summary>
    public int MaxBatchItems { get; init; } = 64;

    /// <summary>Gets the largest response the engine builds (default 4 MiB); a batch exceeding it gets Response Too Large.</summary>
    public int MaxResponseSize { get; init; } = 4 * 1024 * 1024;

    /// <summary>Gets the supported protocol versions, highest first.</summary>
    public static IReadOnlyList<KmipVersion> SupportedVersions { get; } = [.. Supported.Reverse()];

    /// <summary>
    /// Processes one encoded request message and returns the encoded response. The request buffer is not modified;
    /// decoded copies of key material are zeroed before returning. The caller must zero the response buffer after
    /// sending it, because it may contain key material.
    /// </summary>
    /// <param name="request">The encoded request message.</param>
    /// <param name="connection">The connection context.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The encoded response message.</returns>
    public async Task<byte[]> ProcessAsync(ReadOnlyMemory<byte> request, KmipConnectionContext connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        TtlvItem? message = null;
        TtlvItem? response = null;
        try
        {
            try
            {
                message = TtlvReader.ReadMessage(request.Span, readerOptions);
            }
            catch (TtlvFormatException ex)
            {
                LogMalformed(connection.RemoteEndpoint, ex.ErrorCode);
                response = ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, "The request is not a valid TTLV message.");
                return TtlvWriter.Encode(response);
            }

            try
            {
                response = await ProcessMessageAsync(message, connection, cancellationToken).ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
                // Safety net: a field of the wrong type outside the per-item handlers must still get an answer, not a
                // dropped connection. Item handlers map this to Invalid Field themselves.
                LogWrongFieldType(connection.RemoteEndpoint);
                response = ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, "The request contains a field of the wrong type.");
            }

            return TtlvWriter.Encode(response);
        }
        finally
        {
            message?.ClearSensitiveData();
            response?.ClearSensitiveData();
        }
    }

    private static KmipVersion Negotiate(KmipVersion requested, out bool supported)
    {
        supported = true;
        if (Supported.Contains(requested))
        {
            return requested;
        }

        KmipVersion? sameMajor = Supported.Where(v => v.Major == requested.Major && v < requested).Cast<KmipVersion?>().LastOrDefault();
        if (sameMajor is { } v2)
        {
            return v2;
        }

        supported = false;
        return requested.Major >= 2 ? KmipVersion.V20 : KmipVersion.V14;
    }

    private static TtlvItem Version(KmipVersion v) => TtlvItem.Structure(
        KmipTag.ProtocolVersion,
        TtlvItem.Integer(KmipTag.ProtocolVersionMajor, v.Major),
        TtlvItem.Integer(KmipTag.ProtocolVersionMinor, v.Minor));

    private static TtlvItem FailedItem(TtlvItem? operation, TtlvItem? batchId, KmipResultStatus status, KmipResultReason reason, string message)
    {
        List<TtlvItem> children = [];
        if (operation is not null)
        {
            children.Add(operation);
        }

        if (batchId is not null)
        {
            children.Add(batchId);
        }

        children.Add(TtlvItem.Enumeration(KmipTag.ResultStatus, (uint)status));
        children.Add(TtlvItem.Enumeration(KmipTag.ResultReason, (uint)reason));
        children.Add(TtlvItem.TextString(KmipTag.ResultMessage, message));
        return TtlvItem.Structure(KmipTag.BatchItem, children);
    }

    private static TtlvItem Failed(KmipResultReason reason, string message)
        => FailedItem(null, null, KmipResultStatus.OperationFailed, reason, message);

    private TtlvItem ErrorResponse(KmipVersion version, KmipResultReason reason, string message)
        => Response(version, null, [Failed(reason, message)]);

    private TtlvItem Response(KmipVersion version, TtlvItem? clientCorrelation, List<TtlvItem> items)
    {
        List<TtlvItem> header =
        [
            Version(version),
            TtlvItem.DateTime(KmipTag.TimeStamp, time.GetUtcNow()),
        ];
        if (clientCorrelation is not null && version >= KmipVersion.V14)
        {
            header.Add(clientCorrelation);
        }

        header.Add(TtlvItem.Integer(KmipTag.BatchCount, items.Count));
        List<TtlvItem> children = [TtlvItem.Structure(KmipTag.ResponseHeader, header), .. items];
        return TtlvItem.Structure(KmipTag.ResponseMessage, children);
    }

    private async Task<TtlvItem> ProcessMessageAsync(TtlvItem message, KmipConnectionContext connection, CancellationToken ct)
    {
        if (message.Tag != KmipTag.RequestMessage)
        {
            return ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, "Expected a Request Message.");
        }

        TtlvItem? header = message.Find(KmipTag.RequestHeader);
        TtlvItem? pv = header?.Find(KmipTag.ProtocolVersion);
        TtlvItem? major = pv?.Find(KmipTag.ProtocolVersionMajor);
        TtlvItem? minor = pv?.Find(KmipTag.ProtocolVersionMinor);
        if (header is null || major is not { Type: TtlvType.Integer } || minor is not { Type: TtlvType.Integer })
        {
            return ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, "The request header or protocol version is missing.");
        }

        KmipVersion version = Negotiate(new KmipVersion(major.IntegerValue, minor.IntegerValue), out bool versionSupported);
        TtlvItem? correlation = header.Find(KmipTag.ClientCorrelationValue);
        if (!versionSupported)
        {
            KmipResultReason versionReason = version.IsV2 ? KmipResultReason.UnsupportedProtocolVersion : KmipResultReason.InvalidMessage;
            return Response(version, correlation, [Failed(versionReason, "The protocol version is not supported.")]);
        }

        List<TtlvItem> batch = [.. message.FindAll(KmipTag.BatchItem)];
        string? headerError = ValidateHeader(header, batch.Count);
        if (headerError is not null)
        {
            bool unsupported = !headerError.StartsWith("Invalid", StringComparison.Ordinal);
            KmipResultReason reason = unsupported ? KmipResultReason.FeatureNotSupported : KmipResultReason.InvalidMessage;
            string text = headerError[(headerError.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim();
            return Response(version, correlation, [Failed(reason, text)]);
        }

        if (batch.Count > MaxBatchItems)
        {
            // Bounds the work, cloud calls and response size one request can cause.
            return Response(version, correlation, [Failed(KmipResultReason.InvalidMessage, $"The request has more than {MaxBatchItems} batch items.")]);
        }

        bool continueOnError = header.Find(KmipTag.BatchErrorContinuationOption) is { Type: TtlvType.Enumeration } option
            && option.EnumerationValue == (uint)KmipBatchErrorContinuationOption.Continue;
        List<TtlvItem> results = [];

        // The rate limit comes first, so it also slows down guessing of header credentials.
        if (rateLimiter is not null && !rateLimiter.TryAcquire("kmip", connection.Principal?.Id, connection.RemoteEndpoint, batch.Count))
        {
            GatewayMetrics.RateLimitRejected("kmip");
            LogRateLimited(connection.Principal?.Id ?? "(unauthenticated)", connection.RemoteEndpoint);
            return Response(version, correlation, DenyAll(batch, connection, KmipResultReason.GeneralFailure, "Rate limit exceeded; retry later.", RequestOutcome.RateLimited));
        }

        if (connection.Principal is null)
        {
            LogUnknownClient(connection.RemoteEndpoint, batch.Count);
            return Response(version, correlation, DenyAll(batch, connection, KmipResultReason.PermissionDenied, "The client certificate is not authorized.", RequestOutcome.Denied));
        }

        if (CheckCredential(header.Find(KmipTag.Authentication), connection) is { } authFailure)
        {
            string outcome = authFailure.Reason == KmipResultReason.AuthenticationNotSuccessful ? RequestOutcome.Denied : RequestOutcome.Rejected;
            return Response(version, correlation, DenyAll(batch, connection, authFailure.Reason, authFailure.Message, outcome));
        }

        KmipOperationContext context = new(connection.Principal, version) { SupportedOperations = handlers.Keys };
        long responseSize = 0;
        foreach (TtlvItem item in batch)
        {
            long started = Stopwatch.GetTimestamp();
            TtlvItem result = await ProcessItemAsync(context, item, ct).ConfigureAwait(false);
            Record(connection, item, result, Stopwatch.GetElapsedTime(started));
            results.Add(result);
            responseSize += result.EncodedLength;
            if (responseSize > MaxResponseSize)
            {
                foreach (TtlvItem built in results)
                {
                    built.ClearSensitiveData();
                }

                return Response(version, correlation, [Failed(KmipResultReason.ResponseTooLarge, "The response would exceed the server's maximum response size.")]);
            }

            bool failed = result.Find(KmipTag.ResultStatus)?.EnumerationValue != (uint)KmipResultStatus.Success;
            if (failed && !continueOnError)
            {
                break;
            }
        }

        TtlvItem response = Response(version, correlation, results);
        if (header.Find(KmipTag.MaximumResponseSize) is { Type: TtlvType.Integer } max && response.EncodedLength > max.IntegerValue)
        {
            response.ClearSensitiveData();
            return Response(version, correlation, [Failed(KmipResultReason.ResponseTooLarge, "The response exceeds the Maximum Response Size.")]);
        }

        return response;
    }

    private static string OperationName(TtlvItem? operation)
        => operation is { Type: TtlvType.Enumeration } && Enum.IsDefined((KmipOperation)operation.EnumerationValue)
            ? ((KmipOperation)operation.EnumerationValue).ToString()
            : "Unknown";

    private static string OutcomeOf(KmipResultReason reason) => reason switch
    {
        KmipResultReason.PermissionDenied or KmipResultReason.AuthenticationNotSuccessful => RequestOutcome.Denied,
        KmipResultReason.ItemNotFound or KmipResultReason.ObjectNotFound => RequestOutcome.NotFound,
        KmipResultReason.GeneralFailure or KmipResultReason.InternalServerError or KmipResultReason.CryptographicFailure => RequestOutcome.Error,
        _ => RequestOutcome.Rejected,
    };

    // The object an item is about: the request's Unique Identifier, or the one a Register/Create response returns.
    private static string TargetOf(TtlvItem item, TtlvItem? result)
    {
        if (item.Find(KmipTag.RequestPayload)?.Find(KmipTag.UniqueIdentifier) is { Type: TtlvType.TextString } requested)
        {
            return requested.TextValue;
        }

        return result?.Find(KmipTag.ResponsePayload)?.Find(KmipTag.UniqueIdentifier) is { Type: TtlvType.TextString } returned ? returned.TextValue : string.Empty;
    }

    private List<TtlvItem> DenyAll(List<TtlvItem> batch, KmipConnectionContext connection, KmipResultReason reason, string message, string outcome)
    {
        List<TtlvItem> results = [];
        foreach (TtlvItem item in batch)
        {
            TtlvItem? operation = item.Find(KmipTag.Operation);
            results.Add(FailedItem(operation, item.Find(KmipTag.UniqueBatchItemID), KmipResultStatus.OperationFailed, reason, message));
            GatewayMetrics.RecordRequest("kmip", OperationName(operation), outcome, TimeSpan.Zero);
        }

        // One audit event per refused message, not per item: a refused client must not be able to multiply audit records.
        string principal = connection.Principal?.Id ?? "(unmatched certificate)";
        string ns = connection.Principal?.Namespace.Value ?? string.Empty;
        string operations = string.Join(",", batch.Select(i => OperationName(i.Find(KmipTag.Operation))).Distinct(StringComparer.Ordinal));
        audit?.Record("kmip", principal, connection.RemoteEndpoint, ns, operations, string.Empty, outcome, $"{reason} ({batch.Count} item(s))");

        return results;
    }

    private void Record(KmipConnectionContext connection, TtlvItem item, TtlvItem result, TimeSpan elapsed)
    {
        bool success = result.Find(KmipTag.ResultStatus)?.EnumerationValue == (uint)KmipResultStatus.Success;
        KmipResultReason reason = success ? KmipResultReason.None : (KmipResultReason)(result.Find(KmipTag.ResultReason)?.EnumerationValue ?? 0);
        string outcome = success ? RequestOutcome.Success : OutcomeOf(reason);
        string operation = OperationName(item.Find(KmipTag.Operation));
        GatewayMetrics.RecordRequest("kmip", operation, outcome, elapsed);
        string detail = success ? "Success" : reason.ToString();
        audit?.Record("kmip", connection.Principal!.Id, connection.RemoteEndpoint, connection.Principal.Namespace.Value, operation, TargetOf(item, result), outcome, detail);
    }

    private static bool WrongType(TtlvItem header, KmipTag tag, TtlvType expected) => header.Find(tag) is { } field && field.Type != expected;

    private static string? ValidateHeader(TtlvItem header, int batchItems)
    {
        TtlvItem? count = header.Find(KmipTag.BatchCount);
        if (count is not { Type: TtlvType.Integer } || count.IntegerValue != batchItems || batchItems == 0)
        {
            return "Invalid: the Batch Count does not match the batch items.";
        }

        // Header fields of the wrong type are refused, never ignored (found by the engine fuzz test).
        if (WrongType(header, KmipTag.BatchErrorContinuationOption, TtlvType.Enumeration) || WrongType(header, KmipTag.AsynchronousIndicator, TtlvType.Boolean)
            || WrongType(header, KmipTag.MaximumResponseSize, TtlvType.Integer))
        {
            return "Invalid: a request header field has the wrong type.";
        }

        if (header.Find(KmipTag.AsynchronousIndicator) is { Type: TtlvType.Boolean, BooleanValue: true })
        {
            return "Async: asynchronous operations are not supported.";
        }

        if (header.Find(KmipTag.BatchErrorContinuationOption)?.EnumerationValue == (uint)KmipBatchErrorContinuationOption.Undo)
        {
            return "Undo: the Undo batch error continuation option is not supported.";
        }

        return null;
    }

    /// <summary>
    /// Checks the header credential against the client rule. A rule without a credential refuses header credentials
    /// (never silently ignored); a rule with one requires exactly a matching Username and Password credential.
    /// </summary>
    private (KmipResultReason Reason, string Message)? CheckCredential(TtlvItem? authentication, KmipConnectionContext connection)
    {
        KmipCredentialRequirement? required = connection.Credential;
        if (required is null)
        {
            return authentication is null
                ? null
                : (KmipResultReason.FeatureNotSupported, "Credentials in the request header are not configured for this client; authentication uses TLS client certificates.");
        }

        TtlvItem[] credentials = [.. authentication?.FindAll(KmipTag.Credential) ?? []];
        if (credentials.Length != 1)
        {
            LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, credentials.Length == 0 ? "missing" : "several credentials");
            return (KmipResultReason.AuthenticationNotSuccessful, "Authentication failed.");
        }

        TtlvItem credential = credentials[0];
        if (credential.Find(KmipTag.CredentialType) is not { Type: TtlvType.Enumeration } type
            || type.EnumerationValue != (uint)KmipCredentialType.UsernameAndPassword)
        {
            LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, "unsupported credential type");
            return (KmipResultReason.FeatureNotSupported, "Only Username and Password credentials are supported.");
        }

        TtlvItem? value = credential.Find(KmipTag.CredentialValue);
        if (value?.Find(KmipTag.Username) is not { Type: TtlvType.TextString } user
            || value.Find(KmipTag.Password) is not { Type: TtlvType.TextString } password
            || !required.Verify(user.TextValue, password.TextValue))
        {
            LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, "wrong username or password");
            return (KmipResultReason.AuthenticationNotSuccessful, "Authentication failed.");
        }

        return null;
    }

    private async Task<TtlvItem> ProcessItemAsync(KmipOperationContext context, TtlvItem item, CancellationToken ct)
    {
        TtlvItem? operation = item.Find(KmipTag.Operation);
        TtlvItem? batchId = item.Find(KmipTag.UniqueBatchItemID);
        if (item.FindAll(KmipTag.MessageExtension).Any(e => e.Find(KmipTag.CriticalityIndicator) is { BooleanValue: true }))
        {
            KmipResultReason extensionReason = context.Version.IsV2 ? KmipResultReason.UnknownMessageExtension : KmipResultReason.FeatureNotSupported;
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, extensionReason, "A critical message extension is not supported.");
        }

        if (operation is not { Type: TtlvType.Enumeration })
        {
            return FailedItem(null, batchId, KmipResultStatus.OperationFailed, KmipResultReason.InvalidMessage, "The batch item has no Operation.");
        }

        KmipOperation op = (KmipOperation)operation.EnumerationValue;
        if (!handlers.TryGetValue(op, out IKmipOperationHandler? handler))
        {
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.OperationNotSupported, "The operation is not supported.");
        }

        TtlvItem? requestPayload = item.Find(KmipTag.RequestPayload);
        if (requestPayload?.Children.FirstOrDefault(c => (context.Version.IsV2 ? V1OnlyPayloadTags : V2OnlyPayloadTags).Contains(c.Tag)) is { } foreign)
        {
            // A structure of the other protocol generation would otherwise be ignored, silently dropping attributes.
            string generation = context.Version.IsV2 ? "1.x" : "2.x";
            LogOperationRejected(op, "KMIP " + generation + " structure");
            return FailedItem(
                operation,
                batchId,
                KmipResultStatus.OperationFailed,
                KmipResultReason.InvalidField,
                $"The {KmipTagNames.GetName(foreign.Tag)} structure is KMIP {generation} syntax and is not valid in a KMIP {context.Version.Major}.{context.Version.Minor} request.");
        }

        try
        {
            TtlvItem? payload = await handler.HandleAsync(context, requestPayload, ct).ConfigureAwait(false);
            List<TtlvItem> children = [operation];
            if (batchId is not null)
            {
                children.Add(batchId);
            }

            children.Add(TtlvItem.Enumeration(KmipTag.ResultStatus, (uint)KmipResultStatus.Success));
            if (payload is not null)
            {
                children.Add(payload);
            }

            return TtlvItem.Structure(KmipTag.BatchItem, children);
        }
        catch (KmipException ex)
        {
            LogOperationFailed(context.Principal.Id, op, ex.Reason);
            return FailedItem(operation, batchId, ex.Status, ex.Reason, ex.ProtocolMessage);
        }
        catch (GatewayException ex)
        {
            KmipResultReason mapped = KmipErrorMapping.Map(ex.Error, context.Version);
            LogOperationFailed(context.Principal.Id, op, mapped);
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, mapped, ex.ProtocolMessage);
        }
        catch (StorageUnavailableException ex)
        {
            LogBackendUnavailable(op, ex);
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, "A backend is temporarily unavailable.");
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or FormatException or OverflowException)
        {
            // Malformed field types surface as InvalidOperationException from typed accessors.
            bool invalidField = ex is InvalidOperationException;
            LogOperationRejected(op, invalidField ? "invalid field" : "internal");
            return invalidField
                ? FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.InvalidField, "A field has an invalid type or value.")
                : FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, "The operation failed.");
        }
#pragma warning disable CA1031 // Last resort: a handler bug must fail its item, not drop the connection after earlier items ran.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogOperationRejected(op, "unexpected " + ex.GetType().Name);
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, "The operation failed.");
        }
    }

    [LoggerMessage(EventId = 2008, Level = LogLevel.Warning, Message = "KMIP request from {Remote} refused: a field outside the batch items has the wrong type")]
    private partial void LogWrongFieldType(string remote);

    [LoggerMessage(EventId = 2007, Level = LogLevel.Warning, Message = "KMIP request of {Principal} from {Remote} refused: rate limit exceeded")]
    private partial void LogRateLimited(string principal, string remote);

    [LoggerMessage(EventId = 2001, Level = LogLevel.Warning, Message = "Malformed KMIP message from {Remote}: {Error}")]
    private partial void LogMalformed(string remote, TtlvErrorCode error);

    [LoggerMessage(EventId = 2002, Level = LogLevel.Warning, Message = "Denied {Count} batch item(s) from unknown client {Remote}")]
    private partial void LogUnknownClient(string remote, int count);

    [LoggerMessage(EventId = 2003, Level = LogLevel.Information, Message = "KMIP {Operation} by {Principal} failed: {Reason}")]
    private partial void LogOperationFailed(string principal, KmipOperation operation, KmipResultReason reason);

    [LoggerMessage(EventId = 2004, Level = LogLevel.Error, Message = "KMIP {Operation} failed: backend unavailable")]
    private partial void LogBackendUnavailable(KmipOperation operation, Exception exception);

    [LoggerMessage(EventId = 2006, Level = LogLevel.Warning, Message = "KMIP header credential of {Principal} from {Remote} refused: {Reason}")]
    private partial void LogCredentialFailed(string principal, string remote, string reason);

    [LoggerMessage(EventId = 2005, Level = LogLevel.Warning, Message = "KMIP {Operation} rejected: {ExceptionType}")]
    private partial void LogOperationRejected(KmipOperation operation, string exceptionType);
}
