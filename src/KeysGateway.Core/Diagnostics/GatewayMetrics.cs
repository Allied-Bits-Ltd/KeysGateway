using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace KeysGateway.Core.Diagnostics;

/// <summary>
/// The gateway's metrics, on the BCL <see cref="Meter"/> named <c>KeysGateway</c>. Any listener can
/// collect them: <c>dotnet-counters monitor --counters KeysGateway</c>, or an OpenTelemetry exporter added by a hosting
/// application. Tags are low-cardinality only (protocol, operation, outcome); they never carry names, identifiers or
/// principals.
/// </summary>
public static class GatewayMetrics
{
    /// <summary>The meter name.</summary>
    public const string MeterName = "KeysGateway";

    private static readonly Meter Meter = new(MeterName, typeof(GatewayMetrics).Assembly.GetName().Version?.ToString(3));

    private static readonly Counter<long> Requests = Meter.CreateCounter<long>(
        "keysgateway.requests", "{request}", "Protocol requests (KMIP batch items, Vault HTTP requests) by operation and outcome.");

    private static readonly Histogram<double> Duration = Meter.CreateHistogram<double>(
        "keysgateway.request.duration", "s", "Processing time of a protocol request, excluding network I/O.");

    private static readonly UpDownCounter<long> Connections = Meter.CreateUpDownCounter<long>(
        "keysgateway.kmip.connections.active", "{connection}", "Open KMIP TLS connections.");

    private static readonly Counter<long> Handshakes = Meter.CreateCounter<long>(
        "keysgateway.tls.rejected", "{connection}", "TLS connections refused or dropped (handshake failure, cipher policy, connection limit).");

    private static readonly Counter<long> RateLimited = Meter.CreateCounter<long>(
        "keysgateway.ratelimit.rejected", "{request}", "Requests refused by the per-principal rate limit.");

    /// <summary>Records one completed protocol request.</summary>
    /// <param name="protocol"><c>kmip</c> or <c>vault</c>.</param>
    /// <param name="operation">A fixed operation name (KMIP operation, or a Vault endpoint class).</param>
    /// <param name="outcome">The outcome category (see <see cref="RequestOutcome"/>).</param>
    /// <param name="elapsed">The processing time.</param>
    public static void RecordRequest(string protocol, string operation, string outcome, TimeSpan elapsed)
    {
        TagList tags = new() { { "protocol", protocol }, { "operation", operation }, { "outcome", outcome } };
        Requests.Add(1, tags);
        Duration.Record(elapsed.TotalSeconds, tags);
    }

    /// <summary>Records a KMIP connection opening (+1) or closing (-1).</summary>
    /// <param name="delta">+1 or -1.</param>
    public static void KmipConnection(int delta) => Connections.Add(delta);

    /// <summary>Records a refused or dropped TLS connection.</summary>
    /// <param name="protocol"><c>kmip</c> or <c>vault</c>.</param>
    /// <param name="reason"><c>handshake</c>, <c>cipher</c> or <c>limit</c>.</param>
    public static void TlsRejected(string protocol, string reason)
        => Handshakes.Add(1, new TagList { { "protocol", protocol }, { "reason", reason } });

    /// <summary>Records a request refused by the rate limit.</summary>
    /// <param name="protocol"><c>kmip</c> or <c>vault</c>.</param>
    public static void RateLimitRejected(string protocol) => RateLimited.Add(1, new TagList { { "protocol", protocol } });
}
