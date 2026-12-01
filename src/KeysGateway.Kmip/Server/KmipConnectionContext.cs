using System.Globalization;

using KeysGateway.Core;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Per-connection state: the authenticated principal (or the reason there is none).
/// </summary>
public sealed class KmipConnectionContext
{
    /// <summary>Initializes a new instance of the <see cref="KmipConnectionContext"/> class.</summary>
    /// <param name="principal">The principal, or <see langword="null"/> if the client certificate matched no rule.</param>
    /// <param name="remoteEndpoint">The remote endpoint, for audit.</param>
    public KmipConnectionContext(GatewayPrincipal? principal, string remoteEndpoint)
    {
        Principal = principal;
        RemoteEndpoint = remoteEndpoint;
    }

    /// <summary>Gets the principal, or <see langword="null"/> for an unknown client (every request is denied).</summary>
    public GatewayPrincipal? Principal { get; }

    /// <summary>
    /// Gets the credential the client must present in each request header, in addition to its certificate, or
    /// <see langword="null"/> if its rule has none (header credentials are then refused).
    /// </summary>
    public KmipCredentialRequirement? Credential { get; init; }

    /// <summary>Gets the remote endpoint.</summary>
    public string RemoteEndpoint { get; }
}
