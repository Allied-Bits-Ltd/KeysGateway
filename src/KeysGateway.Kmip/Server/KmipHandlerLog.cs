using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Builds the arguments of the handlers' Debug and Trace messages. Callers check the level first, because the lists
/// are built eagerly. Attribute values are never included, only names, indexes and TTLV types.
/// </summary>
internal static class KmipHandlerLog
{
    /// <summary>The most list entries one message shows.</summary>
    private const int MaxEntries = 32;

    /// <summary>Joins names for a message, or returns the "none" text for an empty list.</summary>
    /// <param name="values">The names.</param>
    /// <returns>The list.</returns>
    public static string List(IEnumerable<string> values)
    {
        List<string> all = [.. values];
        if (all.Count == 0)
        {
            return KmipMessages.DetailNone.CurrentValue;
        }

        string joined = string.Join(",", all.Take(MaxEntries));
        return all.Count > MaxEntries ? string.Create(CultureInfo.InvariantCulture, $"{joined},+{all.Count - MaxEntries}") : joined;
    }

    /// <summary>Formats an optional number for a message, or returns the "none" text.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The text.</returns>
    public static string Value(int? value) => value is { } v ? v.ToString(CultureInfo.InvariantCulture) : KmipMessages.DetailNone.CurrentValue;

    /// <summary>Formats an optional date for a message (ISO 8601, UTC), or returns the "none" text.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The text.</returns>
    public static string Value(DateTimeOffset? value) => value is { } v ? v.UtcDateTime.ToString("O", CultureInfo.InvariantCulture) : KmipMessages.DetailNone.CurrentValue;

    /// <summary>Formats an identifier for a message, or returns the "none" text if it is empty.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The text.</returns>
    public static string Value(string? value) => string.IsNullOrEmpty(value) ? KmipMessages.DetailNone.CurrentValue : value;

    /// <summary>Logs the request attributes of an operation at Trace: name, index and TTLV type of each.</summary>
    /// <param name="logger">The logger.</param>
    /// <param name="operation">The operation.</param>
    /// <param name="attributes">The parsed attributes.</param>
    public static void TraceParsed(ILogger logger, KmipOperation operation, IReadOnlyList<KmipAttributeEntry> attributes)
    {
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogAttributesParsed(operation, attributes.Count, List(attributes.Select(Describe)));
        }
    }

    /// <summary>Logs, at Trace, how the request attributes of Create or Register were mapped to the core request.</summary>
    /// <param name="logger">The logger.</param>
    /// <param name="operation">The operation.</param>
    /// <param name="request">The mapped request.</param>
    public static void TraceMapped(ILogger logger, KmipOperation operation, RegisterRequest request)
    {
        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogAttributesMapped(
                operation,
                Value(request.Algorithm),
                Value(request.LengthBits),
                Value(request.UsageMask),
                Value(request.ActivationDate),
                request.Names.Count,
                request.Groups.Count,
                List(request.ProtocolAttributes.Keys.Order(StringComparer.Ordinal)));
        }
    }

    /// <summary>Logs, at Debug, an operation on one object without further parameters.</summary>
    /// <param name="context">The operation context.</param>
    /// <param name="operation">The operation.</param>
    /// <param name="uid">The object's identifier.</param>
    public static void ObjectOperation(KmipOperationContext context, KmipOperation operation, string uid)
    {
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogObjectOperation(operation, uid, context.Principal.Id);
        }
    }

    /// <summary>Logs, at Debug, a change of one attribute instance.</summary>
    /// <param name="context">The operation context.</param>
    /// <param name="operation">The operation.</param>
    /// <param name="uid">The object's identifier.</param>
    /// <param name="attribute">The attribute name.</param>
    /// <param name="index">The attribute index.</param>
    public static void AttributeChange(KmipOperationContext context, KmipOperation operation, string uid, string attribute, int index)
    {
        if (context.Logger.IsEnabled(LogLevel.Debug))
        {
            context.Logger.LogAttributeChanging(operation, uid, context.Principal.Id, attribute, index);
        }
    }

    private static string Describe(KmipAttributeEntry entry)
        => string.Create(CultureInfo.InvariantCulture, $"{entry.Name}[{entry.Index}]:{entry.Value.Type}");
}
