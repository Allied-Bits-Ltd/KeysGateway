using System.Net;
using System.Net.Sockets;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// The key under which per-client limits count a remote address: an IPv4 address as it is (IPv4-mapped IPv6 addresses
/// included), and an IPv6 address by its /64 network, the smallest block a single host or customer is usually given.
/// Without this, one host could use any number of IPv6 addresses to get
/// any number of per-address allowances.
/// </summary>
public static class ClientAddress
{
    /// <summary>Gets the key of an address.</summary>
    /// <param name="address">The address, or <see langword="null"/>.</param>
    /// <returns>The key; <c>?</c> for no address.</returns>
    public static string Key(IPAddress? address)
    {
        if (address is null)
        {
            return "?";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4().ToString();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        Span<byte> bytes = stackalloc byte[16];
        _ = address.TryWriteBytes(bytes, out _);
        bytes[8..].Clear();
        return new IPAddress(bytes) + "/64";
    }

    /// <summary>Gets the key of a remote endpoint or address given as text ("10.0.0.5:51234", "[::1]:51234", "::1").</summary>
    /// <param name="remote">The text, or <see langword="null"/>.</param>
    /// <returns>The key; the text itself when it is neither an address nor an endpoint.</returns>
    public static string Key(string? remote)
    {
        if (string.IsNullOrEmpty(remote))
        {
            return "?";
        }

        // A bare address is used whole: cutting at the last ':' would merge IPv6 addresses into a few shared keys.
        if (IPAddress.TryParse(remote, out IPAddress? bare))
        {
            return Key(bare);
        }

        return IPEndPoint.TryParse(remote, out IPEndPoint? endpoint) ? Key(endpoint.Address) : remote;
    }
}
