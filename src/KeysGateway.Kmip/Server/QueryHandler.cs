using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Query (KMIP 1.4 §4.25; 2.0 §6.1.37). Reports the supported operations and object types and the vendor.
/// Query functions for features the gateway does not have (application namespaces, extensions, attestation, RNGs,
/// validations, profiles, capabilities, registration methods, defaults, storage masks) are answered with no items,
/// which states truthfully that none are supported.
/// </summary>
public sealed class QueryHandler : IKmipOperationHandler
{
    /// <summary>The Vendor Identification returned by Query Server Information.</summary>
    public const string VendorIdentification = "KeysGateway";

    private static readonly KmipObjectType[] ObjectTypes = [KmipObjectType.SymmetricKey, KmipObjectType.SecretData, KmipObjectType.OpaqueObject];

    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.Query;

    /// <inheritdoc/>
    public Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        HashSet<KmipQueryFunction> functions = [];
        foreach (TtlvItem item in payload?.FindAll(KmipTag.QueryFunction) ?? [])
        {
            if (item.Type != TtlvType.Enumeration || (item.EnumerationValue < 0x8000_0000 && !Enum.IsDefined((KmipQueryFunction)item.EnumerationValue)))
            {
                throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.QueryFunctionNotRecognized.GetValue(c)));
            }

            functions.Add((KmipQueryFunction)item.EnumerationValue);
        }

        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogQueryRequested(context.Principal.Id, KmipHandlerLog.List(functions.Select(f => f.ToString())));
        }

        List<TtlvItem> children = [];
        if (functions.Contains(KmipQueryFunction.QueryOperations))
        {
            children.AddRange(context.SupportedOperations
                .Where(op => op != KmipOperation.SetAttribute || context.Version.IsV2)
                .Order()
                .Select(op => TtlvItem.Enumeration(KmipTag.Operation, (uint)op)));
        }

        if (functions.Contains(KmipQueryFunction.QueryObjects))
        {
            children.AddRange(ObjectTypes.Select(t => TtlvItem.Enumeration(KmipTag.ObjectType, (uint)t)));
        }

        if (functions.Contains(KmipQueryFunction.QueryServerInformation))
        {
            children.Add(TtlvItem.TextString(KmipTag.VendorIdentification, VendorIdentification));
        }

        return Task.FromResult<TtlvItem?>(TtlvItem.Structure(KmipTag.ResponsePayload, children));
    }
}
