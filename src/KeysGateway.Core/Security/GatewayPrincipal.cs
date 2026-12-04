using KeysGateway.Core.Translations;
using KeysGateway.Localization;

namespace KeysGateway.Core.Security;

/// <summary>
/// An authenticated client, bound to exactly one namespace.
/// </summary>
/// <param name="Id">A stable identifier for audit (for example, the matched client rule name).</param>
/// <param name="Namespace">The namespace the principal may access.</param>
/// <param name="Permissions">The granted permissions.</param>
/// <param name="AuthenticationMethod">How the principal authenticated, for audit (for example, "mtls").</param>
public sealed record GatewayPrincipal(string Id, NamespaceId Namespace, GatewayPermissions Permissions, string AuthenticationMethod)
{
    /// <summary>Throws <see cref="GatewayException"/> unless the principal holds all of <paramref name="required"/>.</summary>
    /// <param name="required">The required permissions.</param>
    public void Demand(GatewayPermissions required)
    {
        if ((Permissions & required) != required)
        {
            throw new GatewayException(GatewayError.PermissionDenied, new LocalizedMessage(c => CoreMessages.OperationNotPermitted.GetValue(c)));
        }
    }
}
