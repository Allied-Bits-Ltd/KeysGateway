using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Kmip.Hosting;
using KeysGateway.Protection;
using KeysGateway.Server.Translations;
using KeysGateway.Storage;
using KeysGateway.Storage.Sqlite;
using KeysGateway.Vault;

namespace KeysGateway.Server.Configuration;

/// <summary>
/// Thrown when the configuration is invalid. The message lists every problem; it never contains secrets.
/// </summary>
public sealed class GatewayConfigurationException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="GatewayConfigurationException"/> class.</summary>
    /// <param name="errors">The problems.</param>
    public GatewayConfigurationException(IReadOnlyList<string> errors)
        : base(ServerMessages.ConfigurationInvalid.CurrentValue + Environment.NewLine + string.Join(Environment.NewLine, errors.Select(e => "  - " + e)))
    {
        Errors = errors;
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayConfigurationException"/> class.</summary>
    public GatewayConfigurationException()
        : this([])
    {
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayConfigurationException"/> class.</summary>
    /// <param name="message">The message.</param>
    public GatewayConfigurationException(string message)
        : base(message)
    {
        Errors = [message];
    }

    /// <summary>Initializes a new instance of the <see cref="GatewayConfigurationException"/> class.</summary>
    /// <param name="message">The message.</param>
    /// <param name="innerException">The inner exception.</param>
    public GatewayConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
        Errors = [message];
    }

    /// <summary>Gets the problems.</summary>
    public IReadOnlyList<string> Errors { get; }
}
