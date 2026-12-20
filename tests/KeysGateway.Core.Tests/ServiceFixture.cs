using KeysGateway.Core.Objects;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Security;
using KeysGateway.Core.Storage.InMemory;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Tests;

/// <summary>
/// A managed-object service over in-memory stores and the development protector, with a controllable clock.
/// </summary>
internal sealed class ServiceFixture : IDisposable
{
    public ServiceFixture(NamespaceOptions? options = null, IMetadataStore? metadata = null, IMaterialStore? material = null)
    {
        Namespace = NamespaceId.Parse("pg-a");
        Metadata = metadata ?? new InMemoryMetadataStore();
        Material = new InMemoryMaterialStore();
        IMaterialStore store = material ?? Material;
        Protector = new DevelopmentKeyProtector();
        Clock = new ManualClock(new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero));
        Options = options ?? new NamespaceOptions();
        Registry = new NamespaceRegistry([new GatewayNamespace(Namespace, Metadata, store, Protector, Options)]);
        Service = NewService();
        Client = new GatewayPrincipal("pg-tde-1", Namespace, GatewayPermissions.DatabaseClient, "test");
    }

    public NamespaceId Namespace { get; }

    public IMetadataStore Metadata { get; }

    public InMemoryMaterialStore Material { get; }

    public DevelopmentKeyProtector Protector { get; }

    public ManualClock Clock { get; }

    public NamespaceOptions Options { get; }

    public NamespaceRegistry Registry { get; }

    public ManagedObjectService Service { get; }

    public GatewayPrincipal Client { get; }

    /// <summary>Gets a Transit mount in the fixture's namespace.</summary>
    public TransitMount TransitMount => new("transit", Namespace);

    /// <summary>A second service instance sharing the same stores (simulates another gateway instance).</summary>
    public ManagedObjectService NewService() => new(Registry, Clock, NullLogger<ManagedObjectService>.Instance);

    /// <summary>A Transit service over the fixture's stores; the caller disposes it.</summary>
    /// <param name="cache">The optional key cache.</param>
    /// <returns>The service.</returns>
    public TransitService NewTransit(TransitKeyCache? cache = null) => new(Registry, Clock, NullLogger<TransitService>.Instance, cache);

    public static RegisterRequest AesKey(string? name, byte fill = 0x5A, int bytes = 32) => new()
    {
        Kind = ManagedObjectKind.SymmetricKey,
        Material = KeyMaterial.Create(bytes, s => s.Fill(fill)),
        Algorithm = "AES",
        LengthBits = bytes * 8,
        UsageMask = 12,
        Names = name is null ? [] : [name],
    };

    public void Dispose()
    {
        Service.Dispose();
        Protector.Dispose();
    }

    // A manual clock. Advance moves the wall clock and the monotonic clock (GetTimestamp) together; SetWallClock moves only
    // the wall clock, as when the system clock is set.
    internal sealed class ManualClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset now = start;
        private long elapsed;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => now;

        public override long GetTimestamp() => elapsed;

        public void Advance(TimeSpan by)
        {
            now += by;
            elapsed += by.Ticks;
        }

        public void SetWallClock(DateTimeOffset value) => now = value;
    }
}
