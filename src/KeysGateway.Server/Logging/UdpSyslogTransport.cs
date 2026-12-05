using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Logging;

/// <summary>RFC 5426: one message per UDP datagram.</summary>
/// <param name="host">The server.</param>
/// <param name="port">The port.</param>
internal sealed class UdpSyslogTransport(string host, int port) : SyslogTransport
{
    private Socket? socket;

    /// <inheritdoc/>
    public override string Endpoint { get; } = string.Create(CultureInfo.InvariantCulture, $"udp://{host}:{port}");

    /// <inheritdoc/>
    public override async ValueTask SendAsync(byte[] message, CancellationToken cancellationToken)
    {
        if (socket is null)
        {
            IPAddress address = await ResolveAsync(host, cancellationToken).ConfigureAwait(false);
            Socket created = new(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                await created.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                created.Dispose();
                throw;
            }

            socket = created;
        }

        await socket.SendAsync(message, SocketFlags.None, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public override ValueTask ResetAsync()
    {
        socket?.Dispose();
        socket = null;
        return ValueTask.CompletedTask;
    }
}
