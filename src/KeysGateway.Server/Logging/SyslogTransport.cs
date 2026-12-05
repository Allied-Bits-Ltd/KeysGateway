using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Sends formatted syslog messages. A failed send throws; the caller then calls <see cref="ResetAsync"/>, waits and
/// sends again, and the transport reconnects.
/// </summary>
internal abstract class SyslogTransport : IAsyncDisposable
{
    /// <summary>The longest wait for a connection or for one send.</summary>
    protected static readonly TimeSpan OperationTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Gets the destination, for messages.</summary>
    public abstract string Endpoint { get; }

    /// <summary>Sends one message.</summary>
    /// <param name="message">The message, without framing.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task.</returns>
    public abstract ValueTask SendAsync(byte[] message, CancellationToken cancellationToken);

    /// <summary>Drops the connection; the next send opens a new one.</summary>
    /// <returns>A task.</returns>
    public abstract ValueTask ResetAsync();

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await ResetAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    /// <summary>Resolves a host to its first address.</summary>
    /// <param name="host">A host name or IP address.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The address.</returns>
    protected static async Task<IPAddress> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(host, out IPAddress? address))
        {
            return address;
        }

        IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        return addresses.Length > 0 ? addresses[0] : throw new SocketException((int)SocketError.HostNotFound);
    }
}
