namespace KeysGateway.TestUtilities;

/// <summary>Which signer certificate <see cref="TestLicensing.Mint"/> signs a test licence key with.</summary>
public enum TestSigner
{
    /// <summary>A signer issued by the trusted test root, with the licence EKU.</summary>
    Valid,

    /// <summary>A signer issued by the trusted test root, without the licence EKU.</summary>
    WithoutEku,

    /// <summary>A signer, with the EKU, issued by a root that the policy does not trust.</summary>
    OtherRoot,
}
