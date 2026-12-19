namespace KeysGateway.Licensing;

/// <summary>
/// The result of checking a licence key, in the order the checks are decided. Everything except <see cref="Valid"/>
/// is a reason to refuse the key.
/// </summary>
public enum LicenseOutcome
{
    /// <summary>The key is genuine, for this product and type, not expired, and covers this version.</summary>
    Valid,

    /// <summary>There is no licence key file.</summary>
    Missing,

    /// <summary>The licence key file could not be read.</summary>
    Unreadable,

    /// <summary>The licence key file contains nothing but white space.</summary>
    Empty,

    /// <summary>The licence key file is larger than any key can be.</summary>
    TooLarge,

    /// <summary>The key text was not copied correctly.</summary>
    Corrupted,

    /// <summary>The key cannot be used with this version of the product.</summary>
    Unsupported,

    /// <summary>The key was not issued by Allied Bits: the signature or the signer is not valid.</summary>
    NotGenuine,

    /// <summary>The key, or its signer, has been withdrawn.</summary>
    Withdrawn,

    /// <summary>The key was issued for another product.</summary>
    OtherProduct,

    /// <summary>The key has a licence type that KeysGateway does not have.</summary>
    UnknownType,

    /// <summary>The key is for the other licence type than the one expected.</summary>
    TypeMismatch,

    /// <summary>The licence has expired and its grace period, if any, has ended.</summary>
    Expired,

    /// <summary>The licence does not cover this version of the product.</summary>
    VersionNotCovered,
}
