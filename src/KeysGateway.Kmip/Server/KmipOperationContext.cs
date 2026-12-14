using System.Globalization;

using KeysGateway.Core;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Localization;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// State shared by the batch items of one request message.
/// </summary>
public sealed class KmipOperationContext
{
    /// <summary>Initializes a new instance of the <see cref="KmipOperationContext"/> class.</summary>
    /// <param name="principal">The principal.</param>
    /// <param name="version">The negotiated version.</param>
    public KmipOperationContext(GatewayPrincipal principal, KmipVersion version)
    {
        Principal = principal;
        Version = version;
    }

    /// <summary>Gets the principal.</summary>
    public GatewayPrincipal Principal { get; }

    /// <summary>Gets the negotiated version.</summary>
    public KmipVersion Version { get; }

    /// <summary>Gets the operations the engine supports (for Query).</summary>
    public IReadOnlyCollection<KmipOperation> SupportedOperations { get; init; } = [];

    /// <summary>Gets the logger for the decisions of the operation handlers (the engine's logger).</summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>Gets or sets the ID Placeholder: the Unique Identifier produced by the previous batch item.</summary>
    public string? IdPlaceholder { get; set; }

    /// <summary>Gets or sets the number of Locate operations without a Name filter in this request so far.</summary>
    internal int IndexLocates { get; set; }

    /// <summary>
    /// Returns the Unique Identifier of a request payload, or the ID Placeholder if the payload omits it.
    /// </summary>
    /// <param name="payload">The request payload.</param>
    /// <returns>The identifier.</returns>
    public string ResolveUniqueIdentifier(Ttlv.TtlvItem? payload)
    {
        Ttlv.TtlvItem? uid = payload?.Find(KmipTag.UniqueIdentifier);
        if (uid is not null)
        {
            if (uid.Type != Ttlv.TtlvType.TextString)
            {
                throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.OnlyTextUniqueIdentifiers.GetValue(c)));
            }

            return uid.TextValue;
        }

        return IdPlaceholder ?? throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.UniqueIdentifierMissing.GetValue(c)));
    }
}
