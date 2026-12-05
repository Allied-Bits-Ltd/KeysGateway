using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Logging;

/// <summary>Adds the syslog output from configuration.</summary>
internal static class SyslogLogging
{
    /// <summary>
    /// Adds the syslog logger provider if <c>Logging:Syslog:Enabled</c> is true and the settings are valid.
    /// </summary>
    /// <param name="logging">The logging builder.</param>
    /// <param name="configuration">The configuration root.</param>
    /// <param name="errorOutput">Where send failures are reported (standard error).</param>
    /// <returns>The configuration problems; when there are any, nothing is added.</returns>
    public static IReadOnlyList<string> AddSyslog(this ILoggingBuilder logging, IConfiguration configuration, TextWriter errorOutput)
    {
        SyslogOptions options = new();
        List<string> errors = [];
        if (!LoggingBinding.TryBind(configuration, SyslogOptions.SectionName, options, errors))
        {
            return errors;
        }

        if (!options.Enabled)
        {
            return [];
        }

#pragma warning disable CA2000 // the service container disposes the provider
        SyslogLoggerProvider? provider = Create(options, errorOutput.WriteLine, TimeProvider.System, errors);
#pragma warning restore CA2000
        if (provider is not null)
        {
            // Registered through a factory: the container disposes what a factory returns (sending the queued messages at
            // shutdown), but never an instance registered as it is.
            logging.Services.AddSingleton<ILoggerProvider>(_ => provider);
        }

        return errors;
    }

    /// <summary>Validates the settings and creates the provider.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="report">Writes a line about send failures.</param>
    /// <param name="time">The clock.</param>
    /// <param name="errors">Receives the problems.</param>
    /// <returns>The provider, or <see langword="null"/> if the settings are invalid.</returns>
    internal static SyslogLoggerProvider? Create(SyslogOptions options, Action<string> report, TimeProvider time, List<string> errors)
    {
        SyslogTransportKind? kind = Validate(options, errors);
        if (kind is not { } k)
        {
            return null;
        }

        string host = options.Host ?? string.Empty;
        int port = options.Port != 0 ? options.Port : k == SyslogTransportKind.Tls ? SyslogOptions.DefaultTlsPort : SyslogOptions.DefaultPort;
        X509Certificate2? clientCertificate = null;
        SyslogTransport transport;
        switch (k)
        {
            case SyslogTransportKind.Udp:
                transport = new UdpSyslogTransport(host, port);
                break;
            case SyslogTransportKind.Tcp:
                transport = new StreamSyslogTransport(host, port, null);
                break;
            case SyslogTransportKind.Tls:
                X509Certificate2Collection? anchors = LoadTrustAnchors(options, errors);
                clientCertificate = LoadClientCertificate(options, errors);
                if (errors.Count > 0)
                {
                    clientCertificate?.Dispose();
                    return null;
                }

                SslClientAuthenticationOptions tls = StreamSyslogTransport.TlsOptions(
                    string.IsNullOrWhiteSpace(options.ServerName) ? host : options.ServerName, anchors, clientCertificate, options.CheckCertificateRevocation);
                transport = new StreamSyslogTransport(host, port, tls);
                break;
            default:
                transport = new LocalSyslogTransport(options.LocalSocketPath);
                break;
        }

        return new SyslogLoggerProvider(options, k, transport, report, time, clientCertificate);
    }

    /// <summary>
    /// Checks <c>Logging:Syslog</c> as the server does at start-up (the settings and, for TLS, the certificate files),
    /// without opening a socket (used by <c>config validate</c>).
    /// </summary>
    /// <param name="configuration">The configuration root.</param>
    /// <returns>The configuration problems.</returns>
    internal static IReadOnlyList<string> Check(IConfiguration configuration)
    {
        SyslogOptions options = new();
        List<string> errors = [];
        if (LoggingBinding.TryBind(configuration, SyslogOptions.SectionName, options, errors) && options.Enabled && Validate(options, errors) == SyslogTransportKind.Tls)
        {
            _ = LoadTrustAnchors(options, errors);
            LoadClientCertificate(options, errors)?.Dispose();
        }

        return errors;
    }

    private static SyslogTransportKind? Validate(SyslogOptions o, List<string> errors)
    {
        const string Where = SyslogOptions.SectionName;
        int before = errors.Count;
        if (!Enum.TryParse(o.Transport, ignoreCase: true, out SyslogTransportKind kind) || !Enum.IsDefined(kind) || int.TryParse(o.Transport, out _))
        {
            errors.Add(ServerMessages.ConfigUnknownValue.Filled(Where, nameof(o.Transport), o.Transport, string.Join(", ", Enum.GetNames<SyslogTransportKind>())));
            return null;
        }

        if (kind == SyslogTransportKind.Local)
        {
            if (OperatingSystem.IsWindows())
            {
                errors.Add(ServerMessages.ConfigSyslogLocalUnsupported.Filled(Where, nameof(SyslogTransportKind.Local)));
            }
            else if (string.IsNullOrWhiteSpace(o.LocalSocketPath))
            {
                errors.Add(ServerMessages.ConfigOptionRequired.Filled(Where, nameof(o.LocalSocketPath)));
            }
        }
        else if (string.IsNullOrWhiteSpace(o.Host))
        {
            errors.Add(ServerMessages.ConfigOptionRequired.Filled(Where, nameof(o.Host)));
        }

        if (o.Port is < 0 or > 65535)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(o.Port), 0, 65535, o.Port));
        }

        if (!SyslogFormatter.IsFacility(o.Facility))
        {
            errors.Add(ServerMessages.ConfigUnknownValue.Filled(Where, nameof(o.Facility), o.Facility, string.Join(", ", SyslogFormatter.FacilityNames)));
        }

        if (o.MaxMessageSize is < SyslogFormatter.MinMessageSize or > SyslogFormatter.MaxMessageSize)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(o.MaxMessageSize), SyslogFormatter.MinMessageSize, SyslogFormatter.MaxMessageSize, o.MaxMessageSize));
        }

        if (o.QueueCapacity is < 1 or > 1_000_000)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(o.QueueCapacity), 1, 1_000_000, o.QueueCapacity));
        }

        if (o.EnterpriseNumber is < 1)
        {
            errors.Add(ServerMessages.ConfigOutOfRange.Filled(Where + ":" + nameof(o.EnterpriseNumber), 1, int.MaxValue, o.EnterpriseNumber.Value));
        }

        if (kind != SyslogTransportKind.Tls)
        {
            foreach ((string name, bool set) in new[]
            {
                (nameof(o.CaFile), !string.IsNullOrWhiteSpace(o.CaFile)),
                (nameof(o.ServerName), !string.IsNullOrWhiteSpace(o.ServerName)),
                (nameof(o.ClientCertificatePath), !string.IsNullOrWhiteSpace(o.ClientCertificatePath)),
                (nameof(o.ClientCertificateKeyPath), !string.IsNullOrWhiteSpace(o.ClientCertificateKeyPath)),
            })
            {
                if (set)
                {
                    errors.Add(ServerMessages.ConfigSyslogTlsOnly.Filled(Where, name));
                }
            }
        }
        else if (string.IsNullOrWhiteSpace(o.ClientCertificatePath) != string.IsNullOrWhiteSpace(o.ClientCertificateKeyPath))
        {
            errors.Add(ServerMessages.ConfigTwoOptionsRequired.Filled(Where, nameof(o.ClientCertificatePath), nameof(o.ClientCertificateKeyPath)));
        }

        return errors.Count == before ? kind : null;
    }

    private static X509Certificate2Collection? LoadTrustAnchors(SyslogOptions o, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(o.CaFile))
        {
            return null;
        }

        try
        {
            X509Certificate2Collection anchors = [];
            anchors.ImportFromPemFile(o.CaFile);
            if (anchors.Count == 0)
            {
                errors.Add(ServerMessages.ConfigCannotLoadCa.Filled(SyslogOptions.SectionName + ":" + nameof(o.CaFile), o.CaFile, ServerMessages.SyslogNoCertificateInFile.CurrentValue));
                return null;
            }

            return anchors;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            errors.Add(ServerMessages.ConfigCannotLoadCa.Filled(SyslogOptions.SectionName + ":" + nameof(o.CaFile), o.CaFile, ex.Message));
            return null;
        }
    }

    private static X509Certificate2? LoadClientCertificate(SyslogOptions o, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(o.ClientCertificatePath) || string.IsNullOrWhiteSpace(o.ClientCertificateKeyPath))
        {
            return null;
        }

        try
        {
            using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(o.ClientCertificatePath, o.ClientCertificateKeyPath);
            byte[] pfx = pem.Export(X509ContentType.Pkcs12, string.Empty);
            try
            {
                // Round-trip through PKCS#12 so the key is usable by SChannel on Windows.
                return X509CertificateLoader.LoadPkcs12(pfx, string.Empty);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            errors.Add(ServerMessages.ConfigCannotLoadCertificate.Filled(SyslogOptions.SectionName + ":" + nameof(o.ClientCertificatePath), ex.Message));
            return null;
        }
    }
}
