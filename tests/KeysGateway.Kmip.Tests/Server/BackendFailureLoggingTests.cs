using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Storage;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>
/// Event 2004 never writes the backend's exception: the log outputs write an
/// exception with its inner exceptions, and a cloud SDK exception can carry the raw request or response.
/// </summary>
public sealed class BackendFailureLoggingTests
{
    private const string SdkText = "RAW-SDK-RESPONSE-TEXT";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Backend_failure_is_logged_with_the_gateway_reason_and_without_the_exception()
    {
        using CollectingLoggerFactory logs = new();
        KmipEngine engine = new([new ThrowingLocate()], TtlvReaderOptions.Default, TimeProvider.System, logs.CreateLogger<KmipEngine>());
        KmipConnectionContext connection = new(new GatewayPrincipal("pg", NamespaceId.Parse("pg-a"), GatewayPermissions.DatabaseClient, "mtls"), "127.0.0.1:1");

        byte[] response = await engine.ProcessAsync(TtlvWriter.Encode(Request(KmipVersion.V14, [PgTdeLocate("x")])), connection, Ct);

        TtlvItem item = TtlvReader.Read(response).Children.Single(c => c.Tag == KmipTag.BatchItem);
        Assert.Equal((uint)KmipResultStatus.OperationFailed, item.Children.Single(c => c.Tag == KmipTag.ResultStatus).EnumerationValue);
        CollectingLoggerFactory.LogEntry entry = Assert.Single(logs.Entries, e => e.EventId == 2004);
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Null(entry.Exception);
        Assert.Contains("KMS Decrypt: the service rejected the request", entry.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains(SdkText, StringComparison.Ordinal));
    }

    private sealed class ThrowingLocate : IKmipOperationHandler
    {
        public KmipOperation Operation => KmipOperation.Locate;

        public Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken)
            => throw new StorageUnavailableException("KMS Decrypt: the service rejected the request", new InvalidOperationException(SdkText));
    }
}
