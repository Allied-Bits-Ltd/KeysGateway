// fixed-text file: a certificate (PEM) and an OID, not messages
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing;

/// <summary>
/// The trust anchors for licence keys, compiled into the product: the Allied Bits root certificate and the
/// extended key usage that a signer certificate must carry. Neither is ever loaded from a file.
/// </summary>
internal static class LicensingTrust
{
    /// <summary>The EKU (an OID) that every licence-key signer certificate must carry.</summary>
    public const string SignerEku = "2.25.188026023633945711327794298033842712523";

    /// <summary>The Allied Bits code-signing root certificate, PEM encoded.</summary>
    public const string RootPem =
        """
        -----BEGIN CERTIFICATE-----
        MIICMjCCAbmgAwIBAgIUWUXFNDYv1euAGc7NGmHo09VJWRAwCgYIKoZIzj0EAwMw
        RjEZMBcGA1UECgwQQWxsaWVkIEJpdHMgTHRkLjEpMCcGA1UEAwwgQWxsaWVkIEJp
        dHMgQ29kZSBTaWduaW5nIFJvb3QgQ0EwIBcNMjYxMjE5MTkzMTA5WhgPMjA1NjEy
        MTkxOTMxMDlaMEYxGTAXBgNVBAoMEEFsbGllZCBCaXRzIEx0ZC4xKTAnBgNVBAMM
        IEFsbGllZCBCaXRzIENvZGUgU2lnbmluZyBSb290IENBMHYwEAYHKoZIzj0CAQYF
        K4EEACIDYgAEa3Hc6WWlFnNzyBMbUn98PNl3K1x/a19wHKE9isO2ko9Q308Ogeik
        Rri6aJ24mg/GCQQUkXPhhte42JxO71zq3EftE01e/jUNKfL2fI7rCk8vEtu3t9WF
        ZouKNcacPGRoo2YwZDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIB
        BjAdBgNVHQ4EFgQUGxHe1ZR6mL4j1/ug+xOc3neoY1UwHwYDVR0jBBgwFoAUGxHe
        1ZR6mL4j1/ug+xOc3neoY1UwCgYIKoZIzj0EAwMDZwAwZAIwKdtRNIRbZ+N+dVgT
        1WeyUVeX1aAd2qRCf3xGdJGqqEFwphEMrml4U/vLihsqZMNpAjBN6ybJreshfvAv
        d1KmSMvehsnMG+KmfCHjtyrH/bkPLFbAje2wIYqpu3EZhSWWokU=
        -----END CERTIFICATE-----
        """;

    /// <summary>Gets the policy that pins the production root and the signer EKU.</summary>
    public static LicenseTrustPolicy Policy { get; } = new LicenseTrustPolicyBuilder()
        .AddRootPem(RootPem)
        .RequireSignerEku(SignerEku)
        .Build();
}
