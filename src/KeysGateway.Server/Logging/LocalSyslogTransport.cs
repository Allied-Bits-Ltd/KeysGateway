using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Logging;

/// <summary>The local syslog socket: a Unix domain datagram socket, one message per datagram.</summary>
/// <param name="path">The socket path.</param>
internal sealed class LocalSyslogTransport(string path) : SyslogTransport
{
    private Socket? socket;

    /// <inheritdoc/>
    public override string Endpoint { get; } = "unix://" + path;

    /// <inheritdoc/>
    public override async ValueTask SendAsync(byte[] message, CancellationToken cancellationToken)
    {
        if (socket is null)
        {
            Socket created = new(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
            try
            {
                await created.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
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
