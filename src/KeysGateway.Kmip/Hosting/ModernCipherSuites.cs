using System.Net.Security;

namespace KeysGateway.Kmip.Hosting;

/// <summary>
/// The modern TLS cipher-suite policy: TLS 1.3 suites and TLS 1.2 ECDHE with AEAD only. On Linux and
/// macOS it is enforced during the handshake through <see cref="Policy"/>. On Windows, where SChannel applies the
/// operating system's policy and .NET cannot set one, the negotiated suite is checked after the handshake with
/// <see cref="IsAllowed"/> and non-compliant connections are dropped.
/// </summary>
public static class ModernCipherSuites
{
    private static readonly TlsCipherSuite[] Suites =
    [
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    private static readonly HashSet<TlsCipherSuite> Allowed = [.. Suites];

    /// <summary>Gets the policy to set on <see cref="SslServerAuthenticationOptions.CipherSuitesPolicy"/> (not Windows).</summary>
    /// <remarks>
    /// Created on first use: constructing a <see cref="CipherSuitesPolicy"/> throws on Windows, so it must not run in this
    /// class's static initializer, which <see cref="IsAllowed"/> also triggers.
    /// </remarks>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("android")]
    public static CipherSuitesPolicy Policy => PolicyHolder.Instance;

    /// <summary>Gets a value indicating whether the policy must be checked after the handshake (Windows).</summary>
    public static bool NeedsPostHandshakeCheck => OperatingSystem.IsWindows();

    /// <summary>Checks a negotiated cipher suite against the policy.</summary>
    /// <param name="suite">The negotiated suite.</param>
    /// <returns><see langword="true"/> if it is allowed.</returns>
    public static bool IsAllowed(TlsCipherSuite suite) => Allowed.Contains(suite);

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("android")]
    private static class PolicyHolder
    {
        public static readonly CipherSuitesPolicy Instance = new(Suites);
    }
}
