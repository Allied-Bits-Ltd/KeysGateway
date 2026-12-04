using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Ttlv;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Kmip.Tests.Server;

/// <summary>
/// A KMIP engine over in-memory stores with message builders shaped like the requests of real clients.
/// </summary>
internal sealed class KmipTestHost : IDisposable
{
    public KmipTestHost(GatewayPermissions permissions = GatewayPermissions.DatabaseClient, NamespaceOptions? options = null, TimeProvider? time = null, KeysGateway.Core.Diagnostics.RequestAudit? audit = null, KeysGateway.Core.Diagnostics.PrincipalRateLimiter? rateLimiter = null, ILoggerFactory? logs = null)
    {
        NamespaceId ns = NamespaceId.Parse("pg-a");
        Protector = new DevelopmentKeyProtector();
        Material = new InMemoryMaterialStore();
        NamespaceRegistry registry = new([new GatewayNamespace(ns, new InMemoryMetadataStore(), Material, Protector, options ?? new NamespaceOptions())]);
        NamespaceId = ns;
        Service = new ManagedObjectService(registry, time ?? TimeProvider.System, NullLogger<ManagedObjectService>.Instance);
        Engine = new KmipEngine(
            KmipHandlers.Create(Service),
            TtlvReaderOptions.Default,
            TimeProvider.System,
            logs is null ? NullLogger<KmipEngine>.Instance : (ILogger<KmipEngine>)new Logger<KmipEngine>(logs),
            audit,
            rateLimiter);
        Connection = new KmipConnectionContext(new GatewayPrincipal("pg-tde-1", ns, permissions, "mtls"), "127.0.0.1:1");
    }

    public DevelopmentKeyProtector Protector { get; }

    public InMemoryMaterialStore Material { get; }

    public NamespaceId NamespaceId { get; }

    public ManagedObjectService Service { get; }

    public KmipEngine Engine { get; }

    public KmipConnectionContext Connection { get; }

    public static TtlvItem Request(KmipVersion version, IEnumerable<TtlvItem> batchItems, IEnumerable<TtlvItem>? extraHeader = null)
    {
        TtlvItem[] items = [.. batchItems];
        List<TtlvItem> header =
        [
            TtlvItem.Structure(
                KmipTag.ProtocolVersion,
                TtlvItem.Integer(KmipTag.ProtocolVersionMajor, version.Major),
                TtlvItem.Integer(KmipTag.ProtocolVersionMinor, version.Minor)),
            .. extraHeader ?? [],
            TtlvItem.Integer(KmipTag.BatchCount, items.Length),
        ];
        return TtlvItem.Structure(KmipTag.RequestMessage, [TtlvItem.Structure(KmipTag.RequestHeader, header), .. items]);
    }

    public static TtlvItem Item(KmipOperation operation, params TtlvItem[] payload)
        => TtlvItem.Structure(
            KmipTag.BatchItem,
            TtlvItem.Enumeration(KmipTag.Operation, (uint)operation),
            TtlvItem.Structure(KmipTag.RequestPayload, payload));

    public static TtlvItem Attr1(string name, TtlvItem value)
        => TtlvItem.Structure(KmipTag.Attribute, TtlvItem.TextString(KmipTag.AttributeName, name), value.WithTag(KmipTag.AttributeValue));

    public static TtlvItem NameValue(string name) => TtlvItem.Structure(
        KmipTag.Name,
        TtlvItem.TextString(KmipTag.NameValue, name),
        TtlvItem.Enumeration(KmipTag.NameType, (uint)KmipNameType.UninterpretedTextString));

    public static TtlvItem RawKeyBlock(byte[] key) => TtlvItem.Structure(
        KmipTag.SymmetricKey,
        TtlvItem.Structure(
            KmipTag.KeyBlock,
            TtlvItem.Enumeration(KmipTag.KeyFormatType, (uint)KmipKeyFormatType.Raw),
            TtlvItem.Structure(KmipTag.KeyValue, TtlvItem.ByteString(KmipTag.KeyMaterial, key)),
            TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, (uint)KmipCryptographicAlgorithm.AES),
            TtlvItem.Integer(KmipTag.CryptographicLength, key.Length * 8)));

    /// <summary>A KMIP 1.4 Register exactly as pg_tde 2.3.0 sends it.</summary>
    public static TtlvItem PgTdeRegister(string name, byte[] key) => Item(
        KmipOperation.Register,
        TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey),
        TtlvItem.Structure(
            KmipTag.TemplateAttribute,
            Attr1("Name", NameValue(name)),
            Attr1("Cryptographic Algorithm", TtlvItem.Enumeration(KmipTag.CryptographicAlgorithm, (uint)KmipCryptographicAlgorithm.AES)),
            Attr1("Cryptographic Length", TtlvItem.Integer(KmipTag.CryptographicLength, key.Length * 8)),
            Attr1("Cryptographic Usage Mask", TtlvItem.Integer(KmipTag.CryptographicUsageMask, 12))),
        RawKeyBlock(key));

    /// <summary>A KMIP 1.4 Locate by name and object type, as pg_tde sends it.</summary>
    public static TtlvItem PgTdeLocate(string name) => Item(
        KmipOperation.Locate,
        TtlvItem.Integer(KmipTag.MaximumItems, 256),
        Attr1("Object Type", TtlvItem.Enumeration(KmipTag.ObjectType, (uint)KmipObjectType.SymmetricKey)),
        Attr1("Name", NameValue(name)));

    public async Task<TtlvItem> SendAsync(TtlvItem request, KmipConnectionContext? connection = null)
    {
        byte[] response = await Engine.ProcessAsync(TtlvWriter.Encode(request), connection ?? Connection, TestContext.Current.CancellationToken);
        return TtlvReader.ReadMessage(response);
    }

    public static IReadOnlyList<TtlvItem> BatchItems(TtlvItem response) => [.. response.FindAll(KmipTag.BatchItem)];

    public static KmipResultStatus Status(TtlvItem batchItem) => (KmipResultStatus)batchItem.Find(KmipTag.ResultStatus)!.EnumerationValue;

    public static KmipResultReason? Reason(TtlvItem batchItem) => (KmipResultReason?)batchItem.Find(KmipTag.ResultReason)?.EnumerationValue;

    public void Dispose()
    {
        Service.Dispose();
        Protector.Dispose();
    }
}
