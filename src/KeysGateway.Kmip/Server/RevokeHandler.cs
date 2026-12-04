using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Revoke (KMIP 1.4 §4.20; 2.0 §6.1.45). Key or CA compromise → Compromised; any other reason: Active → Deactivated.
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class RevokeHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Revoke;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        if (payload is null)
        {
            throw new KmipException(KmipResultReason.InvalidMessage, new LocalizedMessage(c => KmipMessages.RevokeHasNoRequestPayload.GetValue(c)));
        }

        TtlvItem reason = KmipObjects.Required(payload, KmipTag.RevocationReason, TtlvType.Structure);
        uint code = KmipObjects.Required(reason, KmipTag.RevocationReasonCode, TtlvType.Enumeration).EnumerationValue;
        if (code == 0 || (code < 0x8000_0000 && !Enum.IsDefined((KmipRevocationReasonCode)code)))
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.RevocationReasonCodeNotRecognized.GetValue(c)));
        }

        string? message = null;
        if (reason.Find(KmipTag.RevocationMessage) is { } m)
        {
            message = m.Type == TtlvType.TextString ? m.TextValue : throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.RevocationMessageMustBeText.GetValue(c)));
        }

        bool compromise = code is (uint)KmipRevocationReasonCode.KeyCompromise or (uint)KmipRevocationReasonCode.CACompromise;
        DateTimeOffset? occurrence = null;
        if (payload.Find(KmipTag.CompromiseOccurrenceDate) is { } date)
        {
            if (!compromise)
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.CompromiseDateOnlyWithCompromise.GetValue(c)));
            }

            occurrence = date.Type == TtlvType.DateTime && date.TryGetDateTime(out DateTimeOffset value)
                ? value
                : throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.CompromiseDateInvalid.GetValue(c)));
        }

        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            object reasonName = code < 0x8000_0000 ? (KmipRevocationReasonCode)code : (object)code;
            context.Logger.LogRevokeRequested(uid, context.Principal.Id, reasonName, KmipHandlerLog.Value(occurrence));
        }

        await service.RevokeAsync(context.Principal, uid, new RevocationRequest(compromise, (int)code, message, occurrence), cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
