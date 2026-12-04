using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Locate (KMIP 1.4 §4.9; 2.0 §6.1.27).
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class LocateHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Locate;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        payload ??= TtlvItem.Structure(KmipTag.RequestPayload);
        if (payload.Find(KmipTag.ObjectGroupMember) is not null)
        {
            throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.ObjectGroupMemberFilterNotSupported.GetValue(c)));
        }

        if (payload.Find(KmipTag.StorageStatusMask) is { } mask
            && (mask.IntegerValue & (int)KmipStorageStatusMask.OnLineStorage) == 0)
        {
            return Response(context, [], 0); // all objects are on-line
        }

        IReadOnlyList<KmipAttributeEntry> attributes = context.Version.IsV2
            ? KmipAttributes.ParseV2(payload.Find(KmipTag.Attributes))
            : KmipAttributes.ParseV1(payload.FindAll(KmipTag.Attribute));

        LocateQuery query = new()
        {
            MaxItems = payload.Find(KmipTag.MaximumItems)?.IntegerValue,
            Offset = payload.Find(KmipTag.OffsetItems)?.IntegerValue ?? 0,
        };
        foreach (KmipAttributeEntry a in attributes)
        {
            query = a.Name switch
            {
                KmipAttributes.Name when query.Name is null => query with
                {
                    Name = a.Value.Find(KmipTag.NameValue)?.TextValue ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NameHasNoNameValue.GetValue(c))),
                },
                "Object Type" => query with { Kind = KmipObjects.KindOf(a.Value.EnumerationValue) }, // fixed text: KMIP attribute name
                "Object Group" when query.Group is null => query with { Group = a.Value.TextValue }, // fixed text: KMIP attribute name
                "State" => query with { State = (ObjectState)a.Value.EnumerationValue },
                "Cryptographic Algorithm" => query with { Algorithm = KmipAttributes.AlgorithmName(a.Value.EnumerationValue) }, // fixed text: KMIP attribute name
                "Cryptographic Length" => query with { LengthBits = a.Value.IntegerValue }, // fixed text: KMIP attribute name
                _ => throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.LocateFilterNotSupported.GetValue(c))),
            };
        }

        if (query.MaxItems is < 0 || query.Offset < 0)
        {
            throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.LocateLimitsNegative.GetValue(c)));
        }

        LocateResult result = await service.LocateAsync(context.Principal, query, cancellationToken).ConfigureAwait(false);
        return Response(context, result.Ids.Select(i => i.Value).ToList(), result.TotalMatches);
    }

    private static TtlvItem Response(KmipOperationContext context, List<string> ids, int total)
    {
        List<TtlvItem> children = [];
        if (context.Version >= new KmipVersion(1, 3))
        {
            children.Add(TtlvItem.Integer(KmipTag.LocatedItems, total));
        }

        children.AddRange(ids.Select(id => TtlvItem.TextString(KmipTag.UniqueIdentifier, id)));
        if (ids.Count > 0)
        {
            context.IdPlaceholder = ids[0];
        }

        return TtlvItem.Structure(KmipTag.ResponsePayload, children);
    }
}
