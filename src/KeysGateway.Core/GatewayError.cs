namespace KeysGateway.Core;

/// <summary>
/// Protocol-neutral error categories raised by the core service. Protocol modules map them to KMIP result reasons
/// or Vault HTTP statuses.
/// </summary>
public enum GatewayError
{
    /// <summary>No error (default value; never raised).</summary>
    None = 0,

    /// <summary>The object does not exist or is not visible to the principal.</summary>
    ObjectNotFound,

    /// <summary>The object has been destroyed.</summary>
    ObjectDestroyed,

    /// <summary>The object's lifecycle state does not permit the operation.</summary>
    WrongState,

    /// <summary>The principal lacks the required permission.</summary>
    PermissionDenied,

    /// <summary>The name is already in use in the namespace.</summary>
    DuplicateName,

    /// <summary>The request is invalid (missing or malformed fields).</summary>
    InvalidRequest,

    /// <summary>The operation or a requested feature is not supported.</summary>
    NotSupported,

    /// <summary>Stored data failed integrity verification. The operation is refused (fail closed).</summary>
    IntegrityFailure,

    /// <summary>A backend is unavailable or throttling; the operation may succeed later.</summary>
    BackendUnavailable,

    /// <summary>A concurrent modification prevented the operation; the client may retry.</summary>
    Conflict,

    /// <summary>The material exceeds the backend's limits.</summary>
    TooLarge,
}
