using System.Globalization;

using KeysGateway.Core;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Maps core errors to KMIP result reasons that exist in the negotiated protocol version.
/// </summary>
public static class KmipErrorMapping
{
    /// <summary>Maps a core exception.</summary>
    /// <param name="error">The core error.</param>
    /// <param name="version">The negotiated version.</param>
    /// <returns>The result reason.</returns>
    public static KmipResultReason Map(GatewayError error, KmipVersion version) => error switch
    {
        GatewayError.ObjectNotFound => version.IsV2 ? KmipResultReason.ObjectNotFound : KmipResultReason.ItemNotFound,
        GatewayError.ObjectDestroyed => version.IsV2 ? KmipResultReason.ObjectDestroyed : KmipResultReason.IllegalOperation,
        GatewayError.WrongState => version.IsV2 ? KmipResultReason.WrongKeyLifecycleState : KmipResultReason.IllegalOperation,
        GatewayError.PermissionDenied => KmipResultReason.PermissionDenied,
        GatewayError.DuplicateName => version.IsV2 ? KmipResultReason.NonUniqueNameAttribute : KmipResultReason.InvalidField,
        GatewayError.InvalidRequest or GatewayError.TooLarge => KmipResultReason.InvalidField,
        GatewayError.Conflict => KmipResultReason.GeneralFailure,
        GatewayError.NotSupported => KmipResultReason.FeatureNotSupported,
        _ => KmipResultReason.GeneralFailure,
    };
}
