namespace KeysGateway.Protection;

/// <summary>
/// The capabilities of an <see cref="IKeyProtector"/>.
/// </summary>
/// <param name="ProviderName">A short provider name for diagnostics, for example "aws-kms".</param>
/// <param name="MaxPlaintextLength">The largest DEK the protector can wrap, in bytes.</param>
/// <param name="WrapsLocally">Whether wrapping happens locally with a public key (for example, Azure RSA wrap).</param>
/// <param name="BindsContext">Whether the protector cryptographically binds <see cref="ProtectionContext"/> to the wrapped key.</param>
/// <param name="IsProductionGrade">Whether the protector may be used in Production mode (development protectors are not).</param>
public sealed record ProtectorCapabilities(
    string ProviderName,
    int MaxPlaintextLength,
    bool WrapsLocally,
    bool BindsContext,
    bool IsProductionGrade);
