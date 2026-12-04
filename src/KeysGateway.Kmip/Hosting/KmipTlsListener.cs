using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Diagnostics;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// The KMIP TLS listener: a raw socket plus <see cref="SslStream"/>, independent of ASP.NET Core.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Invalid client certificate chains are rejected during the handshake; valid certificates that match no client
/// rule are accepted and every request is denied.</item>
/// <item>Limits: concurrent connections, handshake timeout, idle timeout between requests, a per-message read timeout,
/// and a maximum message size checked from the 8-byte header before allocation.</item>
/// <item>Request and response buffers are zeroed after use because they may contain key material.</item>
/// </list>
/// </remarks>
public sealed class KmipTlsListener : BackgroundService
{
    private readonly KmipServerOptions options;
    private readonly KmipEngine engine;
    private readonly ILogger<KmipTlsListener> logger;
    private readonly SemaphoreSlim connections;
    private readonly SemaphoreSlim handshakes;
    private readonly Dictionary<string, int> pendingByAddress = new(StringComparer.Ordinal);
    private readonly TaskCompletionSource<IPEndPoint> started = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Replaced as a whole on reload; each connection takes one snapshot of both at accept time.
    private volatile ClientCertificateAuthenticator authenticator;
    private volatile SslStreamCertificateContext? certificateContext;

    /// <summary>Initializes a new instance of the <see cref="KmipTlsListener"/> class.</summary>
    /// <param name="options">The options.</param>
    /// <param name="engine">The KMIP engine.</param>
    /// <param name="logger">The logger.</param>
    public KmipTlsListener(KmipServerOptions options, KmipEngine engine, ILogger<KmipTlsListener> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        this.options = options;
        this.engine = engine;
        this.logger = logger;
        authenticator = new ClientCertificateAuthenticator(options);
        connections = new SemaphoreSlim(options.MaxConnections, options.MaxConnections);
        handshakes = new SemaphoreSlim(options.MaxPendingHandshakes, options.MaxPendingHandshakes);
    }

    /// <summary>Gets a task that completes with the bound endpoint once the listener is accepting connections.</summary>
    public Task<IPEndPoint> Started => started.Task;

    /// <summary>
    /// Applies new access settings without a restart: the server certificate and chain, trusted client CAs and
    /// intermediates, revocation mode, client rules and the credential pepper are taken from <paramref name="updated"/>;
    /// limits, address and port are not. New connections use the new settings. Open connections re-match their client
    /// certificate against the new rules at their next request; chain trust and revocation, checked at the handshake,
    /// apply to new connections.
    /// </summary>
    /// <param name="updated">The new settings.</param>
    /// <exception cref="ArgumentException">The settings are invalid; nothing was changed.</exception>
    public void Reload(KmipServerOptions updated)
    {
        ArgumentNullException.ThrowIfNull(updated);
        X509Certificate2 certificate = updated.ServerCertificate ?? throw new ArgumentException(KmipMessages.ListenerNeedsServerCertificate.CurrentValue, nameof(updated));
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException(KmipMessages.ServerCertificateHasNoPrivateKey.CurrentValue, nameof(updated));
        }

        ClientCertificateAuthenticator nextAuthenticator = new(updated); // validates the rules
        SslStreamCertificateContext nextContext = SslStreamCertificateContext.Create(certificate, updated.ServerCertificateChain, offline: true);
        authenticator = nextAuthenticator;
        certificateContext = nextContext;
        logger.LogReloaded(updated.ClientRules.Count, certificate.Thumbprint);
    }

    /// <inheritdoc/>
    public override void Dispose()
    {
        connections.Dispose();
        handshakes.Dispose();
        base.Dispose();
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        X509Certificate2 serverCertificate = options.ServerCertificate
            ?? throw new InvalidOperationException(KmipMessages.ListenerHasNoServerCertificate.CurrentValue);
        if (!serverCertificate.HasPrivateKey)
        {
            throw new InvalidOperationException(KmipMessages.ServerCertificateHasNoPrivateKey.CurrentValue);
        }

        certificateContext = SslStreamCertificateContext.Create(serverCertificate, options.ServerCertificateChain, offline: true);

        using Socket listener = new(options.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        if (options.Address.Equals(IPAddress.IPv6Any))
        {
            listener.DualMode = true;
        }

        try
        {
            listener.Bind(new IPEndPoint(options.Address, options.Port));
            listener.Listen(backlog: 512);
        }
        catch (SocketException ex)
        {
            started.TrySetException(ex);
            throw;
        }

        IPEndPoint bound = (IPEndPoint)listener.LocalEndPoint!;
        logger.LogListening(bound);
        started.TrySetResult(bound);

        List<Task> active = [];
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                Socket client = await listener.AcceptAsync(stoppingToken).ConfigureAwait(false);

                // Unfinished handshakes have their own, smaller pool with a per-address cap, so clients that never
                // complete a handshake cannot take the connection slots of authenticated clients.
                string address = (client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "?";
                if (!TryEnterHandshake(address))
                {
                    logger.LogConnectionLimit(client.RemoteEndPoint);
                    GatewayMetrics.TlsRejected("kmip", "limit");
                    client.Dispose();
                    continue;
                }

                active.RemoveAll(t => t.IsCompleted);
#pragma warning disable CA2025 // HandleConnectionAsync owns and disposes the socket.
                active.Add(Task.Run(() => HandleConnectionAsync(client, address, stoppingToken), CancellationToken.None));
#pragma warning restore CA2025
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }

        await Task.WhenAll(active).ConfigureAwait(false);
    }

    private async Task HandleConnectionAsync(Socket socket, string address, CancellationToken stoppingToken)
    {
        string remote = socket.RemoteEndPoint?.ToString() ?? "?";
        bool countedConnection = false;
        bool inHandshake = true;
        bool hasSlot = false;
        X509Certificate2? clientCert = null;
        try
        {
            socket.NoDelay = true;
            NetworkStream network = new(socket, ownsSocket: true);
            await using ConfiguredAsyncDisposable networkScope = network.ConfigureAwait(false);
            SslStream ssl = new(network, leaveInnerStreamOpen: false);
            await using ConfiguredAsyncDisposable sslScope = ssl.ConfigureAwait(false);

            ClientCertificateAuthenticator auth = authenticator;
            using (CancellationTokenSource handshake = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                handshake.CancelAfter(options.HandshakeTimeout);
                await ssl.AuthenticateAsServerAsync(ServerOptions(auth, certificateContext), handshake.Token).ConfigureAwait(false);
            }

            LeaveHandshake(address);
            inHandshake = false;

            if (ModernCipherSuites.NeedsPostHandshakeCheck && !ModernCipherSuites.IsAllowed(ssl.NegotiatedCipherSuite))
            {
                // Windows applies the OS cipher policy during the handshake; enforce the modern cipher-suite policy here instead.
                GatewayMetrics.TlsRejected("kmip", "cipher");
                logger.LogCipherRefused(remote, ssl.NegotiatedCipherSuite);
                return;
            }

            if (!await connections.WaitAsync(0, stoppingToken).ConfigureAwait(false))
            {
                logger.LogConnectionLimit(socket.RemoteEndPoint);
                GatewayMetrics.TlsRejected("kmip", "limit");
                return;
            }

            hasSlot = true;
            GatewayMetrics.KmipConnection(1);
            countedConnection = true;

            KmipConnectionContext context;
            if (ssl.RemoteCertificate is not null)
            {
                clientCert = X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
                context = auth.CreateContext(clientCert, remote);
                logger.LogConnected(remote, context.Principal?.Id ?? KmipMessages.PrincipalNoMatchingClientRule.CurrentValue, ssl.SslProtocol);
            }
            else
            {
                context = new KmipConnectionContext(null, remote);
                logger.LogConnected(remote, KmipMessages.PrincipalNoClientCertificate.CurrentValue, ssl.SslProtocol);
            }

            await ServeAsync(ssl, new Session(auth, context, clientCert, remote), stoppingToken).ConfigureAwait(false);
        }
        catch (AuthenticationException)
        {
            logger.LogHandshakeFailed(remote, KmipMessages.HandshakeAuthenticationFailed.CurrentValue);
            GatewayMetrics.TlsRejected("kmip", "handshake");
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            logger.LogTimeout(remote);
        }
        catch (OperationCanceledException)
        {
            // shutting down
        }
        catch (IOException)
        {
            logger.LogDisconnected(remote);
        }
        catch (TtlvFormatException ex)
        {
            logger.LogFramingError(remote, ex.ErrorCode);
        }
#pragma warning disable CA1031 // Last resort: one connection's unexpected failure must be logged, not lost with the task.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            logger.LogUnexpected(remote, ex.GetType().Name);
        }
        finally
        {
            if (countedConnection)
            {
                GatewayMetrics.KmipConnection(-1);
            }

            clientCert?.Dispose();
            socket.Dispose();
            if (inHandshake)
            {
                LeaveHandshake(address);
            }

            if (hasSlot)
            {
                connections.Release();
            }
        }
    }

    private async Task ServeAsync(SslStream ssl, Session session, CancellationToken stoppingToken)
    {
        while (true)
        {
            byte[]? request;
            using (CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                // The idle timeout bounds the wait for the next request; once its first byte arrives, the message read
                // timeout bounds the rest, so a slow sender cannot stretch one message over the idle timeout.
                idle.CancelAfter(options.IdleTimeout);
                request = await TtlvFraming.ReadMessageAsync(ssl, options.MaxMessageSize, options.MessageReadTimeout, idle.Token, stoppingToken).ConfigureAwait(false);
            }

            if (request is not null && !session.Refresh(authenticator, this))
            {
                CryptographicOperations.ZeroMemory(request);
                return; // the client certificate expired: close the connection
            }

            KmipConnectionContext context = session.Context;

            if (request is null)
            {
                return; // clean close
            }

            byte[]? response = null;
            try
            {
                response = await engine.ProcessAsync(request, context, stoppingToken).ConfigureAwait(false);
                using CancellationTokenSource write = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                write.CancelAfter(options.MessageReadTimeout);
                await ssl.WriteAsync(response, write.Token).ConfigureAwait(false);
                await ssl.FlushAsync(write.Token).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(request);
                if (response is not null)
                {
                    CryptographicOperations.ZeroMemory(response);
                }
            }

            if (context.Principal is null)
            {
                return; // a certificate matching no client rule gets one denied response, then the connection closes
            }
        }
    }

    private bool TryEnterHandshake(string address)
    {
        lock (pendingByAddress)
        {
            int pending = pendingByAddress.GetValueOrDefault(address);
            if (pending >= options.MaxPendingHandshakesPerAddress || !handshakes.Wait(0))
            {
                return false;
            }

            pendingByAddress[address] = pending + 1;
            return true;
        }
    }

    private void LeaveHandshake(string address)
    {
        lock (pendingByAddress)
        {
            int pending = pendingByAddress.GetValueOrDefault(address) - 1;
            if (pending <= 0)
            {
                pendingByAddress.Remove(address);
            }
            else
            {
                pendingByAddress[address] = pending;
            }

            handshakes.Release();
        }
    }

    private SslServerAuthenticationOptions ServerOptions(ClientCertificateAuthenticator auth, SslStreamCertificateContext? serverCertificate)
    {
        SslServerAuthenticationOptions result = new()
        {
            ServerCertificateContext = serverCertificate,
            ClientCertificateRequired = options.RequireClientCertificate,
            EnabledSslProtocols = options.Protocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck, // the client chain is checked by the authenticator
            AllowRenegotiation = false,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (certificate is null)
                {
                    return !options.RequireClientCertificate && errors == SslPolicyErrors.RemoteCertificateNotAvailable;
                }

                using X509Certificate2 cert = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                return auth.Validate(cert, chain);
            },
        };
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsAndroid())
        {
            result.CipherSuitesPolicy = ModernCipherSuites.Policy;
        }

        return result;
    }

    /// <summary>
    /// The identity of one connection. After a reload, the next request re-matches the client certificate against the
    /// current client rules (a removed or narrowed rule applies to open connections too), and an expired certificate
    /// closes the connection. Chain trust is checked at the handshake; removing a CA takes effect
    /// for new connections, while removing or pinning the rule takes effect at once.
    /// </summary>
    private sealed class Session(ClientCertificateAuthenticator authenticator, KmipConnectionContext context, X509Certificate2? certificate, string remote)
    {
        private ClientCertificateAuthenticator authenticator = authenticator;

        public KmipConnectionContext Context { get; private set; } = context;

        public bool Refresh(ClientCertificateAuthenticator current, KmipTlsListener owner)
        {
            if (certificate is null)
            {
                return true;
            }

            if (certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            {
                owner.logger.LogCertificateExpired(remote);
                return false;
            }

            if (!ReferenceEquals(current, authenticator))
            {
                authenticator = current;
                Context = current.CreateContext(certificate, remote);
                owner.logger.LogRematched(remote, Context.Principal?.Id ?? KmipMessages.PrincipalNoMatchingClientRule.CurrentValue);
            }

            return true;
        }
    }
}
