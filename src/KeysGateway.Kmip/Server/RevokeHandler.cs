using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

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
            throw new KmipException(KmipResultReason.InvalidMessage, "The Revoke request has no Request Payload.");
        }

        TtlvItem reason = KmipObjects.Required(payload, KmipTag.RevocationReason, TtlvType.Structure);
        uint code = KmipObjects.Required(reason, KmipTag.RevocationReasonCode, TtlvType.Enumeration).EnumerationValue;
        if (code == 0 || (code < 0x8000_0000 && !Enum.IsDefined((KmipRevocationReasonCode)code)))
        {
            throw KmipException.InvalidField("The Revocation Reason Code is not recognized.");
        }

        string? message = null;
        if (reason.Find(KmipTag.RevocationMessage) is { } m)
        {
            message = m.Type == TtlvType.TextString ? m.TextValue : throw KmipException.InvalidField("The Revocation Message must be a text string.");
        }

        bool compromise = code is (uint)KmipRevocationReasonCode.KeyCompromise or (uint)KmipRevocationReasonCode.CACompromise;
        DateTimeOffset? occurrence = null;
        if (payload.Find(KmipTag.CompromiseOccurrenceDate) is { } date)
        {
            if (!compromise)
            {
                throw KmipException.InvalidField("A Compromise Occurrence Date is only allowed with a compromise reason.");
            }

            occurrence = date.Type == TtlvType.DateTime && date.TryGetDateTime(out DateTimeOffset value)
                ? value
                : throw KmipException.InvalidField("The Compromise Occurrence Date is invalid.");
        }

        await service.RevokeAsync(context.Principal, uid, new RevocationRequest(compromise, (int)code, message, occurrence), cancellationToken).ConfigureAwait(false);
        context.IdPlaceholder = uid;
        return KmipAttributeRequests.Payload(uid);
    }
}
