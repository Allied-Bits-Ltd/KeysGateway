using Microsoft.Extensions.Logging;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// Structured audit events: one event per protocol request, under the dedicated <c>KeysGateway.Audit</c>
/// log category, so a deployment can route the audit trail to its own sink with ordinary logging configuration.
/// </summary>
/// <remarks>
/// An event records who (principal, remote endpoint), what (protocol, operation, namespace, target) and the result. It
/// never contains key material, secret values, tokens or credentials. The target is an object identifier (KMIP) or a
/// mount and path (Vault); paths and names describe the database topology, so the audit sink needs the same protection
/// as the metadata.
/// </remarks>
public sealed partial class RequestAudit
{
    /// <summary>The log category of audit events.</summary>
    public const string Category = "KeysGateway.Audit";

    private readonly ILogger logger;

    /// <summary>Initializes a new instance of the <see cref="RequestAudit"/> class.</summary>
    /// <param name="loggers">The logger factory; events go to the <see cref="Category"/> category.</param>
    public RequestAudit(ILoggerFactory loggers)
    {
        ArgumentNullException.ThrowIfNull(loggers);
        logger = loggers.CreateLogger(Category);
    }

    /// <summary>Records one request.</summary>
    /// <param name="protocol"><c>kmip</c> or <c>vault</c>.</param>
    /// <param name="principal">The principal, or a placeholder such as <c>(unauthenticated)</c>.</param>
    /// <param name="remote">The remote endpoint.</param>
    /// <param name="ns">The namespace, or an empty string when none applies.</param>
    /// <param name="operation">The operation.</param>
    /// <param name="target">The object identifier or mount and path, or an empty string.</param>
    /// <param name="outcome">The outcome category.</param>
    /// <param name="detail">The protocol-level result (for example a KMIP result reason or an HTTP status).</param>
    public void Record(string protocol, string principal, string remote, string ns, string operation, string target, string outcome, string detail)
        => LogRequest(protocol, principal, remote, ns, operation, target, outcome, detail);

    [LoggerMessage(EventId = 9001, Level = LogLevel.Information,
        Message = "audit protocol={Protocol} principal={Principal} remote={Remote} namespace={Namespace} operation={Operation} target={Target} outcome={Outcome} detail={Detail}")]
    private partial void LogRequest(string protocol, string principal, string remote, string @namespace, string operation, string target, string outcome, string detail);
}
