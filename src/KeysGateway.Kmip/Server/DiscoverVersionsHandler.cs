using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// KMIP Discover Versions (KMIP 1.4 §4.26; 2.0 §6.1.13). Without a client list, all supported versions are returned,
/// highest first; with one, the versions both sides support, in the client's order of preference.
/// </summary>
public sealed class DiscoverVersionsHandler : IKmipOperationHandler
{
    /// <inheritdoc/>
    public KmipOperation Operation => KmipOperation.DiscoverVersions;

    /// <inheritdoc/>
    public Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        List<KmipVersion> requested = [];
        foreach (TtlvItem pv in payload?.FindAll(KmipTag.ProtocolVersion) ?? [])
        {
            TtlvItem major = KmipObjects.Required(pv, KmipTag.ProtocolVersionMajor, TtlvType.Integer);
            TtlvItem minor = KmipObjects.Required(pv, KmipTag.ProtocolVersionMinor, TtlvType.Integer);
            requested.Add(new KmipVersion(major.IntegerValue, minor.IntegerValue));
        }

        List<KmipVersion> result = requested.Count == 0
            ? [.. KmipEngine.SupportedVersions]
            : [.. requested.Where(KmipEngine.SupportedVersions.Contains).Distinct()];
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogVersionsDiscovered(
                context.Principal.Id,
                KmipHandlerLog.List(requested.Select(v => v.ToString())),
                KmipHandlerLog.List(result.Select(v => v.ToString())));
        }

        List<TtlvItem> children = [];
        foreach (KmipVersion v in result)
        {
            children.Add(TtlvItem.Structure(
                KmipTag.ProtocolVersion,
                TtlvItem.Integer(KmipTag.ProtocolVersionMajor, v.Major),
                TtlvItem.Integer(KmipTag.ProtocolVersionMinor, v.Minor)));
        }

        return Task.FromResult<TtlvItem?>(TtlvItem.Structure(KmipTag.ResponsePayload, children));
    }
}
