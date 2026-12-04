using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Get Attributes (KMIP 1.4 §4.12; 2.0 §6.1.23).
/// </summary>
/// <param name="service">The managed-object service.</param>
public sealed class GetAttributesHandler(ManagedObjectService service) : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.GetAttributes;

    /// <inheritdoc/>
    public async Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        string uid = context.ResolveUniqueIdentifier(payload);
        ManagedObject obj = await service.GetMetadataAsync(context.Principal, uid, cancellationToken).ConfigureAwait(false);
        IReadOnlyList<KmipAttributeEntry> all = KmipAttributes.FromObject(obj);

        HashSet<string> requested = new(StringComparer.Ordinal);
        foreach (TtlvItem item in payload?.Children ?? [])
        {
            if (item.Tag == KmipTag.AttributeName && !context.Version.IsV2)
            {
                requested.Add(item.TextValue);
            }
            else if (item.Tag == KmipTag.AttributeReference && context.Version.IsV2)
            {
                requested.Add(item.Type == TtlvType.Enumeration
                    ? KmipTagNames.GetName((KmipTag)item.EnumerationValue) ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.UnknownAttributeReference.GetValue(c)))
                    : (item.Find(KmipTag.VendorIdentification)?.TextValue ?? "x") + "-" + (item.Find(KmipTag.AttributeName)?.TextValue ?? string.Empty));
            }
        }

        // Requested attributes that the object does not have are simply absent from the response (the specification's
        // behaviour); they are not an error.
        List<KmipAttributeEntry> selected = requested.Count == 0 ? [.. all] : [.. all.Where(a => requested.Contains(a.Name))];
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            string names = requested.Count == 0 ? KmipMessages.DetailAll.CurrentValue : KmipHandlerLog.List(requested);
            context.Logger.LogAttributesRequested(Operation, uid, context.Principal.Id, names, selected.Count, all.Count);
        }

        context.IdPlaceholder = uid;
        List<TtlvItem> children = [TtlvItem.TextString(KmipTag.UniqueIdentifier, uid)];
        children.AddRange(KmipAttributes.Encode(selected, context.Version));
        if (context.Logger.IsEnabled(LogLevel.Trace))
        {
            context.Logger.LogAttributesEncoded(Operation, uid, children.Count - 1, context.Version.ToString());
        }

        return TtlvItem.Structure(KmipTag.ResponsePayload, children);
    }
}
