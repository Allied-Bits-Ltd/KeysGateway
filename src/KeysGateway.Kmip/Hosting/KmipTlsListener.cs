using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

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
    private const int TlsHandshakeRecord = 22;
    private const int TlsRecordHeaderLength = 5;
    private const int TlsMaxRecordLength = 16384;
    private const int TlsClientHelloType = 1;
    private const int TlsHandshakeHeaderLength = 4;

    /// <summary>
    /// How many bytes of records the ClientHello wait looks at, at most: room for a ClientHello of up to 16 KiB, even in
    /// many small records. A ClientHello spread over more is refused.
    /// </summary>
    private const int ClientHelloPeekLimit = 2 * TlsMaxRecordLength;

    /// <summary>
    /// What <see cref="ClientHelloBytesNeeded"/> returns for a ClientHello that declares more than 16 KiB or is spread
    /// over more than <see cref="ClientHelloPeekLimit"/> bytes of records: the connection is refused.
    /// </summary>
    internal const int ClientHelloTooLarge = -1;

    /// <summary>
    /// What <see cref="ClientHelloBytesNeeded"/> returns for data that is not a ClientHello in TLS handshake records: the
    /// connection is refused.
    /// </summary>
    internal const int NotClientHello = -2;

    private static readonly TimeSpan AcceptRetryDelay = TimeSpan.FromMilliseconds(500);

    /// <summary>
    /// How long a connection waits after it last recorded its address as known before it records it again, so that a
    /// long-lived connection keeps its address known and can make it established.
    /// </summary>
    private static readonly TimeSpan KnownAddressRefresh = TimeSpan.FromMinutes(10);

    private readonly KmipServerOptions options;
    private readonly KmipEngine engine;
    private readonly ILogger<KmipTlsListener> logger;
    private readonly SemaphoreSlim connections;

    // The handshake pool, guarded by pendingByAddress. A share of it is kept for source addresses from which a client
    // with a matching certificate connected recently: anonymous connections (anyone who can reach the port) cannot take
    // those slots, so they cannot lock out the clients the gateway serves.
    private readonly Dictionary<string, int> pendingByAddress = new(StringComparer.Ordinal);
    private readonly int anonymousHandshakeLimit;
    private readonly TaskCompletionSource<IPEndPoint> started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int pendingHandshakes;
    private int pendingAnonymous;

    // The addresses that may use the reserved slots, also guarded by pendingByAddress.
    private KnownClientAddresses knownAddresses;
    private TimeProvider time = TimeProvider.System;
    private int knownAddressCapacity = KnownClientAddresses.DefaultCapacity;

    // Refused connections and failed handshakes are cheap for anyone who can reach the port: their warnings are logged
    // once per address and interval, and the rest are counted (events 3130 and 3131). Failed handshakes have one throttle
    // per reason, so that a count shared by many clients (event 3130) has one reason too. Connections that time out are
    // logged the same way (event 3004, counted in 3133). Without RequireClientCertificate, anyone can also complete the handshake: the
    // connections without a client certificate (event 3002, counted in 3134) and their framing errors (event 3006,
    // counted in 3135) are logged the same way.
    private TimeSpan refusalInterval = TimeSpan.FromSeconds(10);
    private int refusalMaxAddresses = 100;
    private RefusalThrottle[] handshakeFailures;
    private RefusalThrottle connectionRefusals;
    private RefusalThrottle timeouts;
    private RefusalThrottle anonymousConnections;
    private RefusalThrottle framingErrors;

    // What decides which certificates match a client rule; a reload that changes it forgets the known addresses.
    private string accessFingerprint;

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
        authenticator = new ClientCertificateAuthenticator(options) { Logger = logger };
        connections = new SemaphoreSlim(options.MaxConnections, options.MaxConnections);
        anonymousHandshakeLimit = options.MaxPendingHandshakes - ReservedHandshakes(options.MaxPendingHandshakes);
        NewRefusalThrottles();
        knownAddresses = new KnownClientAddresses(knownAddressCapacity, time, logger);
        accessFingerprint = AccessFingerprint(options);
    }

    /// <summary>
    /// Gets how long after a logged refusal (event 3003 or 3007) further refusals of the same address are only counted
    /// (10 seconds); for tests.
    /// </summary>
    internal TimeSpan RefusalInterval
    {
        get
        {
            return refusalInterval;
        }

        init
        {
            refusalInterval = value;
            NewRefusalThrottles();
        }
    }

    /// <summary>
    /// Gets how many addresses get a warning of their own per interval (100); beyond that, further addresses share one
    /// warning and count, shown as coming from many clients. For tests.
    /// </summary>
    internal int RefusalMaxAddresses
    {
        get
        {
            return refusalMaxAddresses;
        }

        init
        {
            refusalMaxAddresses = value;
            NewRefusalThrottles();
        }
    }

    /// <summary>Gets the clock of the known client addresses (the system clock); for tests.</summary>
    internal TimeProvider Time
    {
        get
        {
            return time;
        }

        init
        {
            time = value;
            knownAddresses = new KnownClientAddresses(knownAddressCapacity, time, logger);
        }
    }

    /// <summary>Gets how many known client addresses the listener remembers (4,096); for tests.</summary>
    internal int KnownAddressCapacity
    {
        get
        {
            return knownAddressCapacity;
        }

        init
        {
            knownAddressCapacity = value;
            knownAddresses = new KnownClientAddresses(knownAddressCapacity, time, logger);
        }
    }

    /// <summary>Gets whether the address counts as known and may use the reserved handshake slots; for tests.</summary>
    /// <param name="address">The address key (see <see cref="AddressKey"/>).</param>
    /// <returns><see langword="true"/> if the address is known.</returns>
    internal bool IsKnownAddressForTests(string address)
    {
        lock (pendingByAddress)
        {
            return IsKnownAddress(address);
        }
    }

    /// <summary>
    /// Gets the call that accepts the next connection; tests replace it to make an accept fail (event 3013).
    /// </summary>
    internal Func<Socket, CancellationToken, ValueTask<Socket>> AcceptConnection { get; init; } = static (listener, ct) => listener.AcceptAsync(ct);

    /// <summary>Gets a task that completes with the bound endpoint once the listener is accepting connections.</summary>
    public Task<IPEndPoint> Started => started.Task;

    /// <summary>
    /// Gets how many of <paramref name="maxPendingHandshakes"/> handshake slots are kept for the source addresses of
    /// recently authenticated clients: a quarter.
    /// </summary>
    /// <param name="maxPendingHandshakes">The size of the handshake pool.</param>
    /// <returns>The reserved slots.</returns>
    internal static int ReservedHandshakes(int maxPendingHandshakes) => maxPendingHandshakes / 4;

    /// <summary>
    /// Applies new access settings without a restart: the server certificate and chain, trusted client CAs and
    /// intermediates, revocation mode, client rules and the credential pepper are taken from <paramref name="updated"/>;
    /// limits, address and port are not. New connections use the new settings. Open connections re-match their client
    /// certificate against the new rules at their next request; chain trust and revocation, checked at the handshake,
    /// apply to new connections.
    /// </summary>
    /// <remarks>
    /// If the client rules, the trusted client CAs and intermediates or the revocation mode change, the listener forgets
    /// the addresses of recently authenticated clients: an address may have become known through a certificate that no
    /// longer matches. Their clients use the reserved handshake slots again once they connect with a matching
    /// certificate.
    /// </remarks>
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

        ClientCertificateAuthenticator nextAuthenticator = new(updated) { Logger = logger }; // validates the rules
        SslStreamCertificateContext nextContext = SslStreamCertificateContext.Create(certificate, updated.ServerCertificateChain, offline: true);
        string nextFingerprint = AccessFingerprint(updated);
        lock (pendingByAddress)
        {
            // Under the lock, together with the clear: a connection that matched with the old authenticator adds its
            // address only while that authenticator is current (see RememberAddress), so it cannot slip in afterwards.
            authenticator = nextAuthenticator;
            if (!string.Equals(nextFingerprint, accessFingerprint, StringComparison.Ordinal))
            {
                accessFingerprint = nextFingerprint;
                ForgetKnownAddresses();
            }
        }

        certificateContext = nextContext;
        logger.LogReloaded(updated.ClientRules.Count, certificate.Thumbprint);
    }

    /// <summary>
    /// Refuses every client until the restart: used when a reload disables KMIP, so that client rules removed in the
    /// same edit stop working at once. New handshakes find no rule, and open connections re-match at their next request.
    /// </summary>
    public void RefuseAllClients()
    {
        KmipServerOptions none = new()
        {
            ServerCertificate = options.ServerCertificate,
            RevocationMode = options.RevocationMode,
            CredentialPepper = options.CredentialPepper,
        };
        none.TrustedClientRoots.AddRange(options.TrustedClientRoots);
        none.ClientIntermediates.AddRange(options.ClientIntermediates);
        ClientCertificateAuthenticator nobody = new(none) { Logger = logger };
        lock (pendingByAddress)
        {
            authenticator = nobody;
            accessFingerprint = AccessFingerprint(none);
            ForgetKnownAddresses();
        }

        logger.LogReloaded(0, options.ServerCertificate?.Thumbprint ?? string.Empty);
    }

    /// <inheritdoc/>
    public override void Dispose()
    {
        connections.Dispose();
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
                Socket client;
                try
                {
                    client = await AcceptConnection(listener, stoppingToken).ConfigureAwait(false);
                }
                catch (SocketException ex) when (IsConnectionError(ex.SocketErrorCode))
                {
                    // One pending connection failed (reset or aborted by its client, or a network error that Linux
                    // reports on accept). Waiting here would let anyone who resets connections stall every accept, so
                    // take the next connection at once.
                    logger.LogAcceptConnectionFailed(ex.SocketErrorCode.ToString());
                    continue;
                }
                catch (SocketException ex)
                {
                    // Too many open files, no buffer space, another error of the listening socket: keep listening, as
                    // Kestrel does, after a pause that lets resources come back. A failed accept loop would stop the
                    // whole gateway.
                    logger.LogAcceptFailed(ex.SocketErrorCode.ToString(), (long)AcceptRetryDelay.TotalMilliseconds);
                    await Task.Delay(AcceptRetryDelay, stoppingToken).ConfigureAwait(false);
                    continue;
                }

                // Unfinished handshakes, and connections whose certificate matches no client rule, have their own pool
                // with a per-address cap, so they cannot take the connection slots of authenticated clients.
                string address = AddressKey((client.RemoteEndPoint as IPEndPoint)?.Address);
                ReportEndedRefusals();
                if (!TryEnterHandshake(address, out bool anonymous))
                {
                    LogConnectionRefused(address, client.RemoteEndPoint);
                    GatewayMetrics.TlsRejected("kmip", "limit");
                    client.Dispose();
                    continue;
                }

                active.RemoveAll(t => t.IsCompleted);
#pragma warning disable CA2025 // HandleConnectionAsync owns and disposes the socket.
                active.Add(Task.Run(() => HandleConnectionAsync(client, address, anonymous, stoppingToken), CancellationToken.None));
#pragma warning restore CA2025
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }

        await Task.WhenAll(active).ConfigureAwait(false);
    }

    /// <summary>
    /// Gets a value indicating whether an accept error concerns only the one pending connection (so the next accept
    /// can follow at once), not the listener or the system's resources.
    /// </summary>
    /// <param name="error">The socket error.</param>
    /// <returns><see langword="true"/> for a per-connection error.</returns>
    internal static bool IsConnectionError(SocketError error) => error is SocketError.ConnectionReset
        or SocketError.ConnectionAborted
        or SocketError.ConnectionRefused
        or SocketError.NetworkReset
        or SocketError.TimedOut
        or SocketError.HostUnreachable
        or SocketError.HostDown
        or SocketError.NetworkUnreachable
        or SocketError.NetworkDown
        or SocketError.ProtocolOption
        or SocketError.ProtocolNotSupported
        or SocketError.OperationNotSupported
        or SocketError.Interrupted
        or SocketError.TryAgain
        or SocketError.WouldBlock;

    private async Task HandleConnectionAsync(Socket socket, string address, bool anonymous, CancellationToken stoppingToken)
    {
        string remote = socket.RemoteEndPoint?.ToString() ?? "?";
        bool countedConnection = false;
        bool inHandshake = true;
        bool hasSlot = false;
        X509Certificate2? clientCert = null;
        ConnectionState state = new();
        if (logger.IsEnabled(LogLevel.Debug))
        {
            logger.LogConnectionAccepted(remote, Volatile.Read(ref pendingHandshakes), (long)options.HandshakeTimeout.TotalMilliseconds);
        }

        try
        {
            socket.NoDelay = true;
            NetworkStream network = new(socket, ownsSocket: true);
            await using ConfiguredAsyncDisposable networkScope = network.ConfigureAwait(false);
            SslStream ssl = new(network, leaveInnerStreamOpen: false);
            await using ConfiguredAsyncDisposable sslScope = ssl.ConfigureAwait(false);

            ClientCertificateAuthenticator auth = authenticator;

            // A client sends its ClientHello at once; a connection that stays silent, or sends only part of it, gives
            // its handshake slot back early instead of holding it for the whole handshake timeout.
            state.Phase = ConnectionState.HelloPhase;
            using (CancellationTokenSource hello = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                hello.CancelAfter(options.ClientHelloTimeout);
                ClientHelloWait wait = await WaitForClientHelloAsync(socket, hello.Token).ConfigureAwait(false);
                if (wait == ClientHelloWait.Closed)
                {
                    state.Cause = "client-closed";
                    return;
                }

                if (wait == ClientHelloWait.TooLarge)
                {
                    // Not worth a handshake slot for the whole handshake timeout: close the connection now.
                    state.Cause = "client-hello-too-large";
                    LogHandshakeFailed(address, remote, HandshakeRefusal.ClientHelloTooLarge);
                    GatewayMetrics.TlsRejected("kmip", "handshake");
                    return;
                }

                if (wait == ClientHelloWait.NotClientHello)
                {
                    // Application data, an alert, an SSL 2.0 hello or garbage: the handshake would wait for a complete
                    // record that may never come, holding the slot for the handshake timeout. Close the connection now.
                    state.Cause = "not-client-hello";
                    LogHandshakeFailed(address, remote, HandshakeRefusal.NotClientHello);
                    GatewayMetrics.TlsRejected("kmip", "handshake");
                    return;
                }
            }

            state.Phase = ConnectionState.HandshakePhase;
            using (CancellationTokenSource handshake = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                handshake.CancelAfter(options.HandshakeTimeout);
                await ssl.AuthenticateAsServerAsync(ServerOptions(auth, certificateContext), handshake.Token).ConfigureAwait(false);
            }

            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogTlsEstablished(remote, KmipEngine.Milliseconds(Stopwatch.GetElapsedTime(state.Opened)), ssl.SslProtocol, ssl.NegotiatedCipherSuite);
            }

            if (ModernCipherSuites.NeedsPostHandshakeCheck && !ModernCipherSuites.IsAllowed(ssl.NegotiatedCipherSuite))
            {
                // Windows applies the OS cipher policy during the handshake; enforce the modern cipher-suite policy here instead.
                GatewayMetrics.TlsRejected("kmip", "cipher");
                logger.LogCipherRefused(remote, ssl.NegotiatedCipherSuite);
                state.Cause = "refused";
                return;
            }

            KmipConnectionContext context;
            if (ssl.RemoteCertificate is not null)
            {
                clientCert = X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.LogClientCertificate(
                        remote,
                        clientCert.Subject,
                        clientCert.Issuer,
                        clientCert.SerialNumber,
                        clientCert.Thumbprint,
                        clientCert.NotAfter.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture));
                }

                context = auth.CreateContext(clientCert, remote);
                state.Principal = context.Principal?.Id ?? KmipMessages.PrincipalNoMatchingClientRule.CurrentValue;
            }
            else
            {
                context = new KmipConnectionContext(null, remote);
                logger.LogNoClientCertificate(remote);
                state.Principal = KmipMessages.PrincipalNoClientCertificate.CurrentValue;
                state.WithoutCertificate = true;
            }

            TimeSpan firstRequest = options.IdleTimeout;
            if (context.Principal is null)
            {
                // A certificate from a trusted CA that matches no client rule gets one denied response. It keeps its
                // handshake slot (small pool, per-address cap) and must send that request within the handshake timeout,
                // so it can never hold the connection slots of matched clients.
                firstRequest = options.HandshakeTimeout;
                state.OneRequestOnly = true; // also if a reload matches it meanwhile: it holds no connection slot
                logger.LogUnmatchedConnectionLimited(remote, (long)firstRequest.TotalMilliseconds);
            }
            else
            {
                LeaveHandshake(address, anonymous);
                inHandshake = false;
                if (!await connections.WaitAsync(0, stoppingToken).ConfigureAwait(false))
                {
                    LogConnectionRefused(address, socket.RemoteEndPoint);
                    GatewayMetrics.TlsRejected("kmip", "limit");
                    state.Cause = "refused";
                    return;
                }

                hasSlot = true;
                GatewayMetrics.KmipConnection(1);
                countedConnection = true;
                logger.LogConnectionSlotTaken(remote, connections.CurrentCount, options.MaxConnections);
            }

            if (state.WithoutCertificate)
            {
                LogAnonymousConnected(address, remote, state.Principal, ssl.SslProtocol);
            }
            else
            {
                logger.LogConnected(remote, state.Principal, ssl.SslProtocol);
            }

            await ServeAsync(ssl, new Session(auth, context, clientCert, remote, address), state, firstRequest, stoppingToken).ConfigureAwait(false);
        }
        catch (AuthenticationException)
        {
            state.Cause = "handshake-failed";
            LogHandshakeFailed(address, remote, HandshakeRefusal.AuthenticationFailed);
            GatewayMetrics.TlsRejected("kmip", "handshake");
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            state.Cause = "timeout";
            LogTimedOut(address, remote);
            logger.LogTimeoutPhase(remote, state.Phase, (long)TimeoutOf(state.Phase).TotalMilliseconds);
        }
        catch (OperationCanceledException)
        {
            state.Cause = "shutdown";
        }
        catch (IOException)
        {
            state.Cause = "io-error";
            logger.LogDisconnected(remote);
        }
        catch (SocketException)
        {
            // The ClientHello wait reads the socket directly: a client that resets the connection before its
            // ClientHello (a port scan, a load balancer's TCP check) is an I/O error like any other, not a fault.
            state.Cause = "io-error";
            logger.LogDisconnected(remote);
        }
        catch (TtlvFormatException ex)
        {
            state.Cause = "framing-error";
            if (state.WithoutCertificate)
            {
                LogAnonymousFramingError(address, remote, ex.ErrorCode);
            }
            else
            {
                logger.LogFramingError(remote, ex.ErrorCode);
            }

            if (logger.IsEnabled(LogLevel.Trace))
            {
                logger.LogFramingDetail(remote, ex.ErrorCode, ex.Offset);
            }
        }
#pragma warning disable CA1031 // Last resort: one connection's unexpected failure must be logged, not lost with the task.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            state.Cause = "error";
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
                LeaveHandshake(address, anonymous);
            }

            if (hasSlot)
            {
                connections.Release();
            }

            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogConnectionClosed(remote, state.Principal, state.Cause, state.Requests, KmipEngine.Milliseconds(Stopwatch.GetElapsedTime(state.Opened)));
            }
        }
    }

    private TimeSpan TimeoutOf(string phase) => phase switch
    {
        ConnectionState.HelloPhase => options.ClientHelloTimeout,
        ConnectionState.HandshakePhase => options.HandshakeTimeout,
        ConnectionState.IdlePhase => options.IdleTimeout,
        _ => options.MessageReadTimeout,
    };

    private async Task ServeAsync(SslStream ssl, Session session, ConnectionState state, TimeSpan firstRequest, CancellationToken stoppingToken)
    {
        bool trace = logger.IsEnabled(LogLevel.Trace);
        KmipConnectionContext served = session.Context;
        while (true)
        {
            byte[]? request;
            state.Phase = ConnectionState.IdlePhase;
            using (CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                // The idle timeout bounds the wait for the next request; once its first byte arrives, the message read
                // timeout bounds the rest, so a slow sender cannot stretch one message over the idle timeout.
                idle.CancelAfter(state.Requests == 0 ? firstRequest : options.IdleTimeout);
                try
                {
                    request = await TtlvFraming.ReadMessageAsync(ssl, options.MaxMessageSize, options.MessageReadTimeout, idle.Token, stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!idle.IsCancellationRequested)
                {
                    state.Phase = ConnectionState.MessagePhase; // the message read timeout, not the idle timeout
                    throw;
                }
            }

            if (request is not null && !session.Refresh(authenticator, this))
            {
                CryptographicOperations.ZeroMemory(request);
                state.Cause = "certificate-expired";
                return; // the client certificate expired: close the connection
            }

            KmipConnectionContext context = session.Context;
            if (!ReferenceEquals(context, served))
            {
                served = context; // re-matched after a reload
                state.Principal = context.Principal?.Id ?? KmipMessages.PrincipalNoMatchingClientRule.CurrentValue;
            }

            if (request is null)
            {
                state.Cause = "client-closed";
                return; // clean close
            }

            int number = ++state.Requests;
            state.Phase = ConnectionState.ProcessPhase;
            logger.LogMessageRead(number, request.Length, session.Remote);
            long received = trace ? Stopwatch.GetTimestamp() : 0;
            byte[]? response = null;
            try
            {
                response = await engine.ProcessAsync(request, context, stoppingToken).ConfigureAwait(false);

                // A client becomes known only once its authenticated session has had a request processed, not with the
                // handshake alone; a long-lived connection records its address again from time to time.
                if (context.Principal is not null && !state.OneRequestOnly
                    && (number == 1 || time.GetElapsedTime(session.LastRemembered) >= KnownAddressRefresh))
                {
                    session.LastRemembered = time.GetTimestamp();
                    RememberAddress(session.Address, session.Authenticator);
                }

                long processed = trace ? Stopwatch.GetTimestamp() : 0;
                state.Phase = ConnectionState.WritePhase;
                using CancellationTokenSource write = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                write.CancelAfter(options.MessageReadTimeout);
                await ssl.WriteAsync(response, write.Token).ConfigureAwait(false);
                await ssl.FlushAsync(write.Token).ConfigureAwait(false);
                if (trace)
                {
                    logger.LogResponseWritten(
                        number,
                        response.Length,
                        session.Remote,
                        KmipEngine.Milliseconds(Stopwatch.GetElapsedTime(received, processed)),
                        KmipEngine.Milliseconds(Stopwatch.GetElapsedTime(processed)));
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(request);
                if (response is not null)
                {
                    CryptographicOperations.ZeroMemory(response);
                }
            }

            if (context.Principal is null || state.OneRequestOnly)
            {
                state.Cause = "unknown-client";
                return; // a certificate matching no client rule gets one denied response, then the connection closes
            }
        }
    }

    // The key of the per-address handshake count: an IPv4 address, or an IPv6 address's /64 network.
    internal static string AddressKey(IPAddress? address) => ClientAddress.Key(address);

    /// <summary>
    /// Waits until the whole ClientHello message has arrived, in as many TLS records as the client splits it into,
    /// without reading it (the TLS handshake reads it afterwards). A connection that sends only part of it, or one record
    /// and then the rest slowly, cannot hold its handshake slot past the ClientHello timeout.
    /// </summary>
    /// <returns>
    /// <see cref="ClientHelloWait.Closed"/> if the client closed the connection before sending anything;
    /// <see cref="ClientHelloWait.TooLarge"/> for a ClientHello that declares more than 16 KiB or is spread over more than
    /// <see cref="ClientHelloPeekLimit"/> bytes of records.
    /// </returns>
    private static async Task<ClientHelloWait> WaitForClientHelloAsync(Socket socket, CancellationToken ct)
    {
        byte[] buffer = new byte[1024];
        int received = await socket.ReceiveAsync(buffer, SocketFlags.Peek, ct).ConfigureAwait(false);
        if (received == 0)
        {
            return ClientHelloWait.Closed;
        }

        int delayMs = 5;
        while (true)
        {
            int needed = ClientHelloBytesNeeded(buffer.AsSpan(0, received));
            if (needed == 0)
            {
                return ClientHelloWait.Complete;
            }

            if (needed == ClientHelloTooLarge)
            {
                return ClientHelloWait.TooLarge;
            }

            if (needed == NotClientHello)
            {
                return ClientHelloWait.NotClientHello;
            }

            // A full buffer may have more behind it: look again at once with a larger one. Otherwise a peek returns what
            // has arrived so far; poll until the message is complete, gently.
            bool full = received == buffer.Length;
            if (needed > buffer.Length)
            {
                buffer = new byte[Math.Min(Math.Max(needed, buffer.Length * 2), ClientHelloPeekLimit)];
            }

            if (!full)
            {
                await Task.Delay(delayMs, ct).ConfigureAwait(false);
                delayMs = Math.Min(delayMs * 2, 100);
            }

            received = await socket.ReceiveAsync(buffer, SocketFlags.Peek, ct).ConfigureAwait(false);
            if (received == 0)
            {
                return ClientHelloWait.Complete; // nothing left to wait for: the handshake reports what went wrong
            }
        }
    }

    /// <summary>
    /// Gets how many bytes must have arrived before the ClientHello message is complete, given the bytes that have
    /// arrived so far.
    /// </summary>
    /// <param name="data">The bytes that have arrived.</param>
    /// <returns>
    /// More than <c>data.Length</c> while the ClientHello is incomplete; 0 once it is complete.
    /// <see cref="ClientHelloTooLarge"/> for a ClientHello that declares more than 16 KiB or is spread over more than
    /// <see cref="ClientHelloPeekLimit"/> bytes of records. <see cref="NotClientHello"/> for anything else: a record
    /// that is not a handshake record before the ClientHello is complete, an invalid record length, or a handshake
    /// message that is not a ClientHello. A real client sends nothing else first, and the handshake could wait for the
    /// rest of such a record for the whole handshake timeout.
    /// </returns>
    internal static int ClientHelloBytesNeeded(ReadOnlySpan<byte> data)
    {
        Span<byte> header = stackalloc byte[TlsHandshakeHeaderLength];
        int headerBytes = 0;
        int handshakeBytes = 0;
        int offset = 0;
        while (true)
        {
            if (data.Length > offset && data[offset] != TlsHandshakeRecord)
            {
                return NotClientHello;
            }

            if (offset + TlsRecordHeaderLength > ClientHelloPeekLimit)
            {
                return ClientHelloTooLarge;
            }

            if (data.Length < offset + TlsRecordHeaderLength)
            {
                return offset + TlsRecordHeaderLength;
            }

            int length = (data[offset + 3] << 8) | data[offset + 4];
            int end = offset + TlsRecordHeaderLength + length;
            if (length == 0 || length > TlsMaxRecordLength)
            {
                return NotClientHello;
            }

            if (end > ClientHelloPeekLimit)
            {
                return ClientHelloTooLarge;
            }

            // The handshake header may be readable before the whole record has arrived: a message that is not a
            // ClientHello, or one too large, is refused without waiting for the rest.
            bool complete = data.Length >= end;
            ReadOnlySpan<byte> fragment = data[(offset + TlsRecordHeaderLength)..Math.Min(end, data.Length)];
            for (int i = 0; i < fragment.Length && headerBytes < TlsHandshakeHeaderLength; i++)
            {
                header[headerBytes++] = fragment[i];
            }

            handshakeBytes += fragment.Length;
            if (headerBytes == TlsHandshakeHeaderLength)
            {
                if (header[0] != TlsClientHelloType)
                {
                    return NotClientHello;
                }

                int messageLength = (header[1] << 16) | (header[2] << 8) | header[3];
                if (messageLength > TlsMaxRecordLength)
                {
                    return ClientHelloTooLarge;
                }

                if (complete && handshakeBytes >= TlsHandshakeHeaderLength + messageLength)
                {
                    return 0;
                }
            }

            if (!complete)
            {
                return end;
            }

            offset = end;
        }
    }

    /// <summary>
    /// Gets what decides which certificates match a client rule and so make their address known: the rules' criteria,
    /// the trusted client CAs and intermediates, and the revocation mode. Credentials and the server certificate are
    /// left out: they do not decide whether a certificate matches.
    /// </summary>
    private static string AccessFingerprint(KmipServerOptions settings)
    {
        StringBuilder text = new();
        foreach (KmipClientRule rule in settings.ClientRules)
        {
            foreach (string? part in (string?[])[rule.Name, rule.Namespace.Value, rule.SubjectCommonName, rule.SanDns, rule.SanUri, rule.SanEmail, rule.Issuer, rule.CertificateSha256, rule.SpkiSha256])
            {
                // A length prefix keeps the parts apart whatever they contain; -1 marks an unset criterion.
                text.Append(part?.Length ?? -1).Append(':').Append(part).Append(';');
            }

            text.Append('|');
        }

        foreach (X509Certificate2Collection certificates in (X509Certificate2Collection[])[settings.TrustedClientRoots, settings.ClientIntermediates])
        {
            text.Append('#');
            foreach (X509Certificate2 certificate in certificates)
            {
                text.Append(certificate.GetCertHashString(HashAlgorithmName.SHA256)).Append(';');
            }
        }

        return text.Append('#').Append(settings.RevocationMode).ToString();
    }

    private static string ReasonText(HandshakeRefusal reason) => reason switch
    {
        HandshakeRefusal.ClientHelloTooLarge => KmipMessages.HandshakeClientHelloTooLarge.CurrentValue,
        HandshakeRefusal.NotClientHello => KmipMessages.HandshakeNotClientHello.CurrentValue,
        _ => KmipMessages.HandshakeAuthenticationFailed.CurrentValue,
    };

    private bool TryEnterHandshake(string address, out bool anonymous)
    {
        lock (pendingByAddress)
        {
            anonymous = !IsKnownAddress(address);
            int pending = pendingByAddress.GetValueOrDefault(address);
            if (pending >= options.MaxPendingHandshakesPerAddress || pendingHandshakes >= options.MaxPendingHandshakes)
            {
                logger.LogHandshakeSlotRefused(address, pending, options.MaxPendingHandshakesPerAddress, options.MaxPendingHandshakes - pendingHandshakes, options.MaxPendingHandshakes);
                return false;
            }

            if (anonymous && pendingAnonymous >= anonymousHandshakeLimit)
            {
                logger.LogAnonymousHandshakeSlotRefused(address, anonymousHandshakeLimit, options.MaxPendingHandshakes - anonymousHandshakeLimit);
                return false;
            }

            pendingByAddress[address] = pending + 1;
            pendingHandshakes++;
            if (anonymous)
            {
                pendingAnonymous++;
            }

            return true;
        }
    }

    private void LeaveHandshake(string address, bool anonymous)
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

            pendingHandshakes--;
            if (anonymous)
            {
                pendingAnonymous--;
            }
        }
    }

    // Called under the lock.
    private bool IsKnownAddress(string address) => knownAddresses.IsKnown(address);

    /// <summary>
    /// Remembers the source address of a client whose certificate matched a client rule and whose request was answered,
    /// so that its next connections may use the reserved handshake slots. The list is bounded, and new addresses cannot
    /// push out established ones (see <see cref="KnownClientAddresses"/>). A client that matched with an authenticator
    /// that a reload has replaced adds nothing: the reload may have forgotten the known addresses because its
    /// certificate no longer matches.
    /// </summary>
    private void RememberAddress(string address, ClientCertificateAuthenticator matchedWith)
    {
        lock (pendingByAddress)
        {
            if (!ReferenceEquals(matchedWith, authenticator))
            {
                return;
            }

            knownAddresses.Remember(address);
        }
    }

    // Called under the lock.
    private void ForgetKnownAddresses()
    {
        logger.LogKnownAddressesForgotten(knownAddresses.Clear());
    }

    [MemberNotNull(nameof(handshakeFailures), nameof(connectionRefusals), nameof(timeouts), nameof(anonymousConnections), nameof(framingErrors))]
    private void NewRefusalThrottles()
    {
        handshakeFailures = [.. Enum.GetValues<HandshakeRefusal>().Select(_ => New())];
        connectionRefusals = New();
        timeouts = New();
        anonymousConnections = New();
        framingErrors = New();
    }

    private RefusalThrottle New() => new(refusalInterval, maxRecordsPerInterval: refusalMaxAddresses);

    /// <summary>
    /// Logs a connection without a client certificate (event 3002) once per address and interval, and counts the rest
    /// (event 3134): without RequireClientCertificate, anyone who can reach the port can open such connections.
    /// </summary>
    private void LogAnonymousConnected(string address, string remote, string principal, SslProtocols protocol)
    {
        if (anonymousConnections.TryRecord(address, new Refusal(address, string.Empty), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogAnonymousConnectionsCount(suppressed, overflow ? RefusalThrottle.ManyClients : address);
            }

            logger.LogConnected(remote, principal, protocol);
        }
    }

    /// <summary>
    /// Logs the framing error of a connection without a client certificate (event 3006) once per address and interval,
    /// and counts the rest (event 3135).
    /// </summary>
    private void LogAnonymousFramingError(string address, string remote, TtlvErrorCode error)
    {
        if (framingErrors.TryRecord(address, new Refusal(address, string.Empty), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogFramingErrorsCount(suppressed, overflow ? RefusalThrottle.ManyClients : address);
            }

            logger.LogFramingError(remote, error);
        }
    }

    /// <summary>Logs a connection that timed out (event 3004) once per address and interval, and counts the rest (event 3133).</summary>
    private void LogTimedOut(string address, string remote)
    {
        if (timeouts.TryRecord(address, new Refusal(address, string.Empty), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogTimeoutsCount(suppressed, overflow ? RefusalThrottle.ManyClients : address);
            }

            logger.LogTimeout(remote);
        }
    }

    /// <summary>
    /// Logs a failed handshake (event 3003) once per address, reason and interval, and counts the rest (event 3130). Each
    /// reason has a throttle of its own, so a count shared by many clients belongs to one reason.
    /// </summary>
    private void LogHandshakeFailed(string address, string remote, HandshakeRefusal refusal)
    {
        string reason = ReasonText(refusal);
        if (handshakeFailures[(int)refusal].TryRecord(address, new Refusal(address, reason), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogHandshakesFailedCount(suppressed, overflow ? RefusalThrottle.ManyClients : address, reason);
            }

            logger.LogHandshakeFailed(remote, reason);
        }
    }

    /// <summary>Logs a connection refused at a limit (event 3007) once per address and interval, and counts the rest (event 3131).</summary>
    private void LogConnectionRefused(string address, EndPoint? remote)
    {
        if (connectionRefusals.TryRecord(address, new Refusal(address, string.Empty), out int suppressed, out bool overflow))
        {
            if (suppressed > 0)
            {
                logger.LogConnectionsRefusedCount(suppressed, overflow ? RefusalThrottle.ManyClients : address);
            }

            logger.LogConnectionLimit(remote);
        }
    }

    /// <summary>
    /// Reports the counts of addresses that went quiet, so that a burst followed by silence still shows its size in the
    /// log; called with each new connection, it looks at the tables at most once per interval.
    /// </summary>
    private void ReportEndedRefusals()
    {
        foreach (RefusalThrottle throttle in handshakeFailures)
        {
            foreach ((object subject, int count, bool overflow) in throttle.TakeEnded())
            {
                Refusal refusal = (Refusal)subject;
                logger.LogHandshakesFailedCount(count, overflow ? RefusalThrottle.ManyClients : refusal.Address, refusal.Reason);
            }
        }

        foreach ((object subject, int count, bool overflow) in connectionRefusals.TakeEnded())
        {
            logger.LogConnectionsRefusedCount(count, overflow ? RefusalThrottle.ManyClients : ((Refusal)subject).Address);
        }

        foreach ((object subject, int count, bool overflow) in timeouts.TakeEnded())
        {
            logger.LogTimeoutsCount(count, overflow ? RefusalThrottle.ManyClients : ((Refusal)subject).Address);
        }

        foreach ((object subject, int count, bool overflow) in anonymousConnections.TakeEnded())
        {
            logger.LogAnonymousConnectionsCount(count, overflow ? RefusalThrottle.ManyClients : ((Refusal)subject).Address);
        }

        foreach ((object subject, int count, bool overflow) in framingErrors.TakeEnded())
        {
            logger.LogFramingErrorsCount(count, overflow ? RefusalThrottle.ManyClients : ((Refusal)subject).Address);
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
    private sealed class Session(ClientCertificateAuthenticator authenticator, KmipConnectionContext context, X509Certificate2? certificate, string remote, string address)
    {
        private ClientCertificateAuthenticator authenticator = authenticator;

        public KmipConnectionContext Context { get; private set; } = context;

        public string Remote => remote;

        /// <summary>Gets the key of the client's source address (see <see cref="AddressKey"/>).</summary>
        public string Address => address;

        /// <summary>Gets the authenticator the client certificate was last matched with.</summary>
        public ClientCertificateAuthenticator Authenticator => authenticator;

        /// <summary>Gets or sets when the connection last recorded its address as known.</summary>
        public long LastRemembered { get; set; }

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

    /// <summary>The outcome of the wait for the ClientHello.</summary>
    private enum ClientHelloWait
    {
        /// <summary>The ClientHello has arrived, or nothing more is worth waiting for: the handshake goes on.</summary>
        Complete,

        /// <summary>The client closed the connection before sending anything.</summary>
        Closed,

        /// <summary>The ClientHello is too large: the connection is refused.</summary>
        TooLarge,

        /// <summary>The client sent something other than a ClientHello: the connection is refused.</summary>
        NotClientHello,
    }

    /// <summary>Why a handshake failed (event 3003): each reason has its own throttle and count (event 3130).</summary>
    private enum HandshakeRefusal
    {
        /// <summary>The TLS handshake failed: an untrusted, expired or wrong-purpose client certificate, or a TLS error.</summary>
        AuthenticationFailed,

        /// <summary>The ClientHello is larger than 16 KiB or spread over more than 32 KiB of records.</summary>
        ClientHelloTooLarge,

        /// <summary>The client sent something other than a ClientHello in TLS handshake records.</summary>
        NotClientHello,
    }

    /// <summary>What the count of refusals that the throttle left out is reported for.</summary>
    private sealed record Refusal(string Address, string Reason);

    /// <summary>What a connection is doing and has done, for its log messages.</summary>
    private sealed class ConnectionState
    {
        public const string HelloPhase = "client-hello";
        public const string HandshakePhase = "handshake";
        public const string IdlePhase = "idle";
        public const string MessagePhase = "message";
        public const string ProcessPhase = "process";
        public const string WritePhase = "write";

        public long Opened { get; } = Stopwatch.GetTimestamp();

        public string Phase { get; set; } = HandshakePhase;

        public string Principal { get; set; } = "?";

        public string Cause { get; set; } = "?";

        public int Requests { get; set; }

        public bool OneRequestOnly { get; set; }

        public bool WithoutCertificate { get; set; }
    }
}
