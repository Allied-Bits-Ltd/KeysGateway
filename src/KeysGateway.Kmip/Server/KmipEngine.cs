using System.Diagnostics;
using System.Security.Cryptography;

using KeysGateway.Core;
using KeysGateway.Core.Diagnostics;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;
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
public sealed class KmipEngine
{
    private const string InvalidTarget = "(not an object identifier)"; // fixed text: machine-readable audit value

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
        long started = Stopwatch.GetTimestamp();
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
                logger.LogMalformed(connection.RemoteEndpoint, ex.ErrorCode);
                if (logger.IsEnabled(LogLevel.Trace))
                {
                    logger.LogTtlvDecodeFailed(connection.RemoteEndpoint, request.Length, ex.ErrorCode, ex.Offset, ex.Tag is { } tag ? TtlvSummary.TagName(tag) : "?");
                }

                response = ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, KmipMessages.RequestNotTtlv.GetValue(MessageLanguages.Protocol));
                return TtlvWriter.Encode(response);
            }

            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogRequestStructure(connection.RemoteEndpoint, TtlvSummary.Describe(message));
            }

            try
            {
                response = await ProcessMessageAsync(message, connection, request.Length, cancellationToken).ConfigureAwait(false);
            }
            catch (InvalidOperationException ex)
            {
                // Safety net: a field of the wrong type outside the per-item handlers must still get an answer, not a
                // dropped connection. Item handlers map this to Invalid Field themselves.
                logger.LogWrongFieldType(connection.RemoteEndpoint);
                if (ex is TtlvWrongTypeException wrong && logger.IsEnabled(LogLevel.Trace))
                {
                    logger.LogRequestFieldWrongType(connection.RemoteEndpoint, TtlvSummary.TagName(wrong.Tag), wrong.Actual.ToString(), wrong.Expected.ToString());
                }

                response = ErrorResponse(KmipVersion.V14, KmipResultReason.InvalidMessage, KmipMessages.RequestFieldWrongType.GetValue(MessageLanguages.Protocol));
            }

            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogResponseStructure(connection.RemoteEndpoint, TtlvSummary.Describe(response));
            }

            byte[] encoded = TtlvWriter.Encode(response);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                int succeeded = response.FindAll(KmipTag.BatchItem).Count(i => i.Find(KmipTag.ResultStatus)?.EnumerationValue == (uint)KmipResultStatus.Success);
                logger.LogRequestCompleted(connection.RemoteEndpoint, Milliseconds(Stopwatch.GetElapsedTime(started)), succeeded, message.FindAll(KmipTag.BatchItem).Count(), encoded.Length);
            }

            return encoded;
        }
        finally
        {
            message?.ClearSensitiveData();
            response?.ClearSensitiveData();
        }
    }

    /// <summary>Rounds a duration to hundredths of a millisecond for log messages.</summary>
    /// <param name="elapsed">The duration.</param>
    /// <returns>The milliseconds.</returns>
    internal static double Milliseconds(TimeSpan elapsed) => Math.Round(elapsed.TotalMilliseconds, 2);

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

    private TtlvItem Refuse(KmipConnectionContext connection, KmipVersion version, TtlvItem? correlation, KmipResultReason reason, string message)
    {
        logger.LogRequestRefused(connection.RemoteEndpoint, reason, message);
        return Response(version, correlation, [Failed(reason, message)]);
    }

    private static string PrincipalName(KmipConnectionContext connection)
        => connection.Principal?.Id ?? KmipMessages.PrincipalNoMatchingClientRule.CurrentValue;

    private async Task<TtlvItem> ProcessMessageAsync(TtlvItem message, KmipConnectionContext connection, int length, CancellationToken ct)
    {
        if (message.Tag != KmipTag.RequestMessage)
        {
            return Refuse(connection, KmipVersion.V14, null, KmipResultReason.InvalidMessage, KmipMessages.ExpectedRequestMessage.GetValue(MessageLanguages.Protocol));
        }

        TtlvItem? header = message.Find(KmipTag.RequestHeader);
        TtlvItem? pv = header?.Find(KmipTag.ProtocolVersion);
        TtlvItem? major = pv?.Find(KmipTag.ProtocolVersionMajor);
        TtlvItem? minor = pv?.Find(KmipTag.ProtocolVersionMinor);
        if (header is null || major is not { Type: TtlvType.Integer } || minor is not { Type: TtlvType.Integer })
        {
            return Refuse(connection, KmipVersion.V14, null, KmipResultReason.InvalidMessage, KmipMessages.HeaderOrVersionMissing.GetValue(MessageLanguages.Protocol));
        }

        KmipVersion requested = new(major.IntegerValue, minor.IntegerValue);
        KmipVersion version = Negotiate(requested, out bool versionSupported);
        TtlvItem? correlation = header.Find(KmipTag.ClientCorrelationValue);
        if (!versionSupported)
        {
            logger.LogVersionRefused(connection.RemoteEndpoint, requested.ToString());
            KmipResultReason versionReason = version.IsV2 ? KmipResultReason.UnsupportedProtocolVersion : KmipResultReason.InvalidMessage;
            return Response(version, correlation, [Failed(versionReason, KmipMessages.ProtocolVersionNotSupported.GetValue(MessageLanguages.Protocol))]);
        }

        if (version != requested)
        {
            logger.LogVersionDowngraded(connection.RemoteEndpoint, requested.ToString(), version.ToString());
        }

        List<TtlvItem> batch = [.. message.FindAll(KmipTag.BatchItem)];
        if (logger.IsEnabled(LogLevel.Debug))
        {
            string operations = string.Join(",", batch.Take(MaxBatchItems).Select(i => OperationName(i.Find(KmipTag.Operation))));
            logger.LogRequestReceived(connection.RemoteEndpoint, PrincipalName(connection), version.ToString(), batch.Count, operations, length);
        }

        if (ValidateHeader(header, batch.Count) is { } headerError)
        {
            return Refuse(connection, version, correlation, headerError.Reason, headerError.Message);
        }

        if (batch.Count > MaxBatchItems)
        {
            // Bounds the work, cloud calls and response size one request can cause.
            return Refuse(connection, version, correlation, KmipResultReason.InvalidMessage, KmipMessages.TooManyBatchItems.Filled(MessageLanguages.Protocol, MaxBatchItems));
        }

        bool continueOnError = header.Find(KmipTag.BatchErrorContinuationOption) is { Type: TtlvType.Enumeration } option
            && option.EnumerationValue == (uint)KmipBatchErrorContinuationOption.Continue;
        List<TtlvItem> results = [];

        // The rate limit comes first, so it also slows down guessing of header credentials.
        if (rateLimiter is not null && !rateLimiter.TryAcquire("kmip", connection.Principal?.Id, connection.RemoteEndpoint, batch.Count))
        {
            GatewayMetrics.RateLimitRejected("kmip");
            logger.LogRateLimited(connection.Principal?.Id ?? KmipMessages.PrincipalUnauthenticated.CurrentValue, connection.RemoteEndpoint);
            logger.LogRequestDenied(connection.RemoteEndpoint, batch.Count, KmipResultReason.GeneralFailure);
            return Response(version, correlation, DenyAll(batch, connection, KmipResultReason.GeneralFailure, KmipMessages.RateLimitExceeded.GetValue(MessageLanguages.Protocol), RequestOutcome.RateLimited));
        }

        if (connection.Principal is null)
        {
            logger.LogUnknownClient(batch.Count, connection.RemoteEndpoint);
            logger.LogRequestDenied(connection.RemoteEndpoint, batch.Count, KmipResultReason.PermissionDenied);
            return Response(version, correlation, DenyAll(batch, connection, KmipResultReason.PermissionDenied, KmipMessages.ClientCertificateNotAuthorized.GetValue(MessageLanguages.Protocol), RequestOutcome.Denied));
        }

        if (CheckCredential(header.Find(KmipTag.Authentication), connection) is { } authFailure)
        {
            string outcome = authFailure.Reason == KmipResultReason.AuthenticationNotSuccessful ? RequestOutcome.Denied : RequestOutcome.Rejected;
            logger.LogRequestDenied(connection.RemoteEndpoint, batch.Count, authFailure.Reason);
            return Response(version, correlation, DenyAll(batch, connection, authFailure.Reason, authFailure.Message, outcome));
        }

        KmipOperationContext context = new(connection.Principal, version) { SupportedOperations = handlers.Keys, Logger = logger };
        long responseSize = 0;
        for (int index = 1; index <= batch.Count; index++)
        {
            TtlvItem item = batch[index - 1];
            long started = Stopwatch.GetTimestamp();
            string? placeholder = context.IdPlaceholder;
            TtlvItem result = await ProcessItemAsync(context, item, index, ct).ConfigureAwait(false);
            TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
            Record(connection, item, result, elapsed);
            if (logger.IsEnabled(LogLevel.Debug))
            {
                LogItemOutcome(connection, index, item, result, elapsed);
            }

            if (context.IdPlaceholder is { } current && !string.Equals(current, placeholder, StringComparison.Ordinal))
            {
                logger.LogIdPlaceholderSet(current, index);
            }

            results.Add(result);
            responseSize += result.EncodedLength;
            if (responseSize > MaxResponseSize)
            {
                foreach (TtlvItem built in results)
                {
                    built.ClearSensitiveData();
                }

                logger.LogResponseTooLarge(connection.Principal.Id, responseSize, MaxResponseSize, nameof(MaxResponseSize));
                return Response(version, correlation, [Failed(KmipResultReason.ResponseTooLarge, KmipMessages.ResponseExceedsServerLimit.GetValue(MessageLanguages.Protocol))]);
            }

            bool failed = result.Find(KmipTag.ResultStatus)?.EnumerationValue != (uint)KmipResultStatus.Success;
            if (failed && !continueOnError)
            {
                if (index < batch.Count)
                {
                    logger.LogBatchStopped(connection.Principal.Id, index, batch.Count - index);
                }

                break;
            }
        }

        TtlvItem response = Response(version, correlation, results);
        if (header.Find(KmipTag.MaximumResponseSize) is { Type: TtlvType.Integer } max && response.EncodedLength > max.IntegerValue)
        {
            logger.LogResponseTooLarge(connection.Principal.Id, response.EncodedLength, max.IntegerValue, nameof(KmipTag.MaximumResponseSize));
            response.ClearSensitiveData();
            return Response(version, correlation, [Failed(KmipResultReason.ResponseTooLarge, KmipMessages.ResponseExceedsMaximumResponseSize.GetValue(MessageLanguages.Protocol))]);
        }

        return response;
    }

    private void LogItemOutcome(KmipConnectionContext connection, int index, TtlvItem item, TtlvItem result, TimeSpan elapsed)
    {
        string operation = OperationName(item.Find(KmipTag.Operation));
        if (result.Find(KmipTag.ResultStatus)?.EnumerationValue == (uint)KmipResultStatus.Success)
        {
            logger.LogItemSucceeded(index, operation, connection.Principal!.Id, Milliseconds(elapsed), KmipHandlerLog.Value(TargetOf(item, result)));
            return;
        }

        KmipResultReason reason = (KmipResultReason)(result.Find(KmipTag.ResultReason)?.EnumerationValue ?? 0);
        string text = result.Find(KmipTag.ResultMessage) is { Type: TtlvType.TextString } message ? message.TextValue : string.Empty;
        logger.LogItemFailed(index, operation, connection.Principal!.Id, Milliseconds(elapsed), reason, text);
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

    // The object an item is about: the request's Unique Identifier, or the one a Register/Create response returns. Only
    // a well-formed object identifier is recorded: the client's text could be up to a message long.
    private static string TargetOf(TtlvItem item, TtlvItem? result)
    {
        if (item.Find(KmipTag.RequestPayload)?.Find(KmipTag.UniqueIdentifier) is { Type: TtlvType.TextString } requested)
        {
            return ObjectId.TryParse(requested.TextValue, out ObjectId id) ? id.Value : InvalidTarget;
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
        string principal = connection.Principal?.Id ?? "(unmatched certificate)"; // fixed text: principal value of the audit line
        string ns = connection.Principal?.Namespace.Value ?? string.Empty;
        string operations = string.Join(",", batch.Select(i => OperationName(i.Find(KmipTag.Operation))).Distinct(StringComparer.Ordinal));
        // fixed text: detail value of the audit line, a fixed format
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

    private static (KmipResultReason Reason, string Message)? ValidateHeader(TtlvItem header, int batchItems)
    {
        TtlvItem? count = header.Find(KmipTag.BatchCount);
        if (count is not { Type: TtlvType.Integer } || count.IntegerValue != batchItems || batchItems == 0)
        {
            return (KmipResultReason.InvalidMessage, KmipMessages.HeaderBatchCountMismatch.GetValue(MessageLanguages.Protocol));
        }

        // Header fields of the wrong type are refused, never ignored (found by the engine fuzz test).
        if (WrongType(header, KmipTag.BatchErrorContinuationOption, TtlvType.Enumeration) || WrongType(header, KmipTag.AsynchronousIndicator, TtlvType.Boolean)
            || WrongType(header, KmipTag.MaximumResponseSize, TtlvType.Integer))
        {
            return (KmipResultReason.InvalidMessage, KmipMessages.HeaderFieldWrongType.GetValue(MessageLanguages.Protocol));
        }

        if (header.Find(KmipTag.AsynchronousIndicator) is { Type: TtlvType.Boolean, BooleanValue: true })
        {
            return (KmipResultReason.FeatureNotSupported, KmipMessages.HeaderAsynchronousNotSupported.GetValue(MessageLanguages.Protocol));
        }

        if (header.Find(KmipTag.BatchErrorContinuationOption)?.EnumerationValue == (uint)KmipBatchErrorContinuationOption.Undo)
        {
            return (KmipResultReason.FeatureNotSupported, KmipMessages.HeaderUndoNotSupported.GetValue(MessageLanguages.Protocol));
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
            if (authentication is null)
            {
                return null;
            }

            logger.LogCredentialUnexpected(connection.Principal!.Id, connection.RemoteEndpoint);
            return (KmipResultReason.FeatureNotSupported, KmipMessages.HeaderCredentialsNotConfigured.GetValue(MessageLanguages.Protocol));
        }

        TtlvItem[] credentials = [.. authentication?.FindAll(KmipTag.Credential) ?? []];
        if (credentials.Length != 1)
        {
            logger.LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, credentials.Length == 0 ? KmipMessages.CredentialFailureMissing.CurrentValue : KmipMessages.CredentialFailureSeveral.CurrentValue);
            return (KmipResultReason.AuthenticationNotSuccessful, KmipMessages.AuthenticationFailed.GetValue(MessageLanguages.Protocol));
        }

        TtlvItem credential = credentials[0];
        if (credential.Find(KmipTag.CredentialType) is not { Type: TtlvType.Enumeration } type
            || type.EnumerationValue != (uint)KmipCredentialType.UsernameAndPassword)
        {
            logger.LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, KmipMessages.CredentialFailureUnsupportedType.CurrentValue);
            return (KmipResultReason.FeatureNotSupported, KmipMessages.OnlyUsernameAndPasswordCredentials.GetValue(MessageLanguages.Protocol));
        }

        TtlvItem? value = credential.Find(KmipTag.CredentialValue);
        if (value?.Find(KmipTag.Username) is not { Type: TtlvType.TextString } user
            || value.Find(KmipTag.Password) is not { Type: TtlvType.TextString } password
            || !required.Verify(user.TextValue, password.TextValue))
        {
            logger.LogCredentialFailed(connection.Principal!.Id, connection.RemoteEndpoint, KmipMessages.CredentialFailureWrongPassword.CurrentValue);
            return (KmipResultReason.AuthenticationNotSuccessful, KmipMessages.AuthenticationFailed.GetValue(MessageLanguages.Protocol));
        }

        logger.LogCredentialAccepted(connection.Principal!.Id, connection.RemoteEndpoint);
        return null;
    }

    private async Task<TtlvItem> ProcessItemAsync(KmipOperationContext context, TtlvItem item, int index, CancellationToken ct)
    {
        TtlvItem? operation = item.Find(KmipTag.Operation);
        TtlvItem? batchId = item.Find(KmipTag.UniqueBatchItemID);
        // Everything before the handler's try must not throw: an exception here would replace the whole response after
        // earlier items ran. Typed accessors are used only after a type check.
        foreach (TtlvItem extension in item.FindAll(KmipTag.MessageExtension))
        {
            TtlvItem? critical = extension.Find(KmipTag.CriticalityIndicator);
            if (critical is not null && critical.Type != TtlvType.Boolean)
            {
                logger.LogOperationRejected(operation is { Type: TtlvType.Enumeration } ? ((KmipOperation)operation.EnumerationValue).ToString() : "?", KmipMessages.RejectedInvalidField.CurrentValue);
                return FailedItem(operation is { Type: TtlvType.Enumeration } ? operation : null, batchId, KmipResultStatus.OperationFailed, KmipResultReason.InvalidField, KmipMessages.FieldInvalidTypeOrValue.GetValue(MessageLanguages.Protocol));
            }

            if (critical is { BooleanValue: true })
            {
                KmipResultReason extensionReason = context.Version.IsV2 ? KmipResultReason.UnknownMessageExtension : KmipResultReason.FeatureNotSupported;
                return FailedItem(operation is { Type: TtlvType.Enumeration } ? operation : null, batchId, KmipResultStatus.OperationFailed, extensionReason, KmipMessages.CriticalMessageExtensionNotSupported.GetValue(MessageLanguages.Protocol));
            }
        }

        if (operation is not { Type: TtlvType.Enumeration })
        {
            return FailedItem(null, batchId, KmipResultStatus.OperationFailed, KmipResultReason.InvalidMessage, KmipMessages.BatchItemHasNoOperation.GetValue(MessageLanguages.Protocol));
        }

        KmipOperation op = (KmipOperation)operation.EnumerationValue;
        if (!handlers.TryGetValue(op, out IKmipOperationHandler? handler))
        {
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.OperationNotSupported, KmipMessages.OperationNotSupported.GetValue(MessageLanguages.Protocol));
        }

        TtlvItem? requestPayload = item.Find(KmipTag.RequestPayload);
        if (requestPayload?.Children.FirstOrDefault(c => (context.Version.IsV2 ? V1OnlyPayloadTags : V2OnlyPayloadTags).Contains(c.Tag)) is { } foreign)
        {
            // A structure of the other protocol generation would otherwise be ignored, silently dropping attributes.
            string generation = context.Version.IsV2 ? "1.x" : "2.x";
            logger.LogOperationRejected(op, KmipMessages.RejectedStructureOfOtherGeneration.Filled(generation));
            return FailedItem(
                operation,
                batchId,
                KmipResultStatus.OperationFailed,
                KmipResultReason.InvalidField,
                KmipMessages.StructureOfOtherGeneration.Filled(MessageLanguages.Protocol, KmipTagNames.GetName(foreign.Tag) ?? string.Empty, generation, context.Version.ToString()));
        }

        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogItemRouted(index, op.ToString(), handler.GetType().Name);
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
            logger.LogOperationFailed(op, context.Principal.Id, ex.Reason);
            return FailedItem(operation, batchId, ex.Status, ex.Reason, ex.ProtocolMessage);
        }
        catch (GatewayException ex)
        {
            KmipResultReason mapped = KmipErrorMapping.Map(ex.Error, context.Version);
            logger.LogOperationFailed(op, context.Principal.Id, mapped);
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, mapped, ex.ProtocolMessage);
        }
        catch (StorageUnavailableException ex)
        {
            logger.LogBackendUnavailable(op, ex.Message); // never the exception object: inner exceptions can carry SDK text
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, KmipMessages.BackendTemporarilyUnavailable.GetValue(MessageLanguages.Protocol));
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or FormatException or OverflowException)
        {
            // Malformed field types surface as InvalidOperationException from typed accessors.
            bool invalidField = ex is InvalidOperationException;
            logger.LogOperationRejected(op, invalidField ? KmipMessages.RejectedInvalidField.CurrentValue : KmipMessages.RejectedInternal.CurrentValue);
            if (ex is TtlvWrongTypeException wrong && logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogItemFieldWrongType(index, op.ToString(), TtlvSummary.TagName(wrong.Tag), wrong.Actual.ToString(), wrong.Expected.ToString());
            }

            return invalidField
                ? FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.InvalidField, KmipMessages.FieldInvalidTypeOrValue.GetValue(MessageLanguages.Protocol))
                : FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, KmipMessages.OperationFailed.GetValue(MessageLanguages.Protocol));
        }
#pragma warning disable CA1031 // Last resort: a handler bug must fail its item, not drop the connection after earlier items ran.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            logger.LogOperationRejected(op, KmipMessages.RejectedUnexpected.Filled(ex.GetType().Name));
            return FailedItem(operation, batchId, KmipResultStatus.OperationFailed, KmipResultReason.GeneralFailure, KmipMessages.OperationFailed.GetValue(MessageLanguages.Protocol));
        }
    }
}
