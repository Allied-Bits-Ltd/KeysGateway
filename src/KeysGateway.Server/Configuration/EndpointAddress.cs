using System.Net;

namespace KeysGateway.Server.Configuration;

/// <summary>Turns the host part of a listen URL into the address Kestrel binds to.</summary>
internal static class EndpointAddress
{
    /// <summary>Parses a listen host: <c>0.0.0.0</c>, <c>*</c> or <c>+</c> (all IPv4), <c>[::]</c> (all IPv6), <c>localhost</c>, or an IP address.</summary>
    /// <param name="host">The host part of the URL.</param>
    /// <returns>The address, or <see langword="null"/> if the host is not one of these.</returns>
    public static IPAddress? Parse(string host) => host switch
    {
        "0.0.0.0" or "*" or "+" => IPAddress.Any,
        "[::]" => IPAddress.IPv6Any,
        "localhost" => IPAddress.Loopback,
        _ => IPAddress.TryParse(host.Trim('[', ']'), out IPAddress? address) ? address : null,
    };
}
