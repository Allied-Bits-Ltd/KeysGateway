namespace KeysGateway.Core.Diagnostics;

/// <summary>The outcome categories of a protocol request (the <c>outcome</c> metric tag and audit field).</summary>
public static class RequestOutcome
{
    /// <summary>The request succeeded.</summary>
    public const string Success = "success";

    /// <summary>Authentication or authorization refused it.</summary>
    public const string Denied = "denied";

    /// <summary>The object or secret does not exist.</summary>
    public const string NotFound = "not_found";

    /// <summary>The request was invalid or unsupported, or conflicted with the object's state.</summary>
    public const string Rejected = "rejected";

    /// <summary>The per-principal rate limit refused it.</summary>
    public const string RateLimited = "rate_limited";

    /// <summary>A backend was unavailable.</summary>
    public const string Unavailable = "unavailable";

    /// <summary>An integrity check failed or an unexpected error occurred.</summary>
    public const string Error = "error";

    /// <summary>The client went away before the request was answered; the request may or may not have taken effect.</summary>
    public const string Cancelled = "cancelled";
}
