using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// A configured namespace: its stores, protector and options.
/// </summary>
/// <param name="Id">The namespace identifier.</param>
/// <param name="Metadata">The metadata store.</param>
/// <param name="Material">The material store.</param>
/// <param name="Protector">The key protector (KEK).</param>
/// <param name="Options">The options.</param>
public sealed record GatewayNamespace(NamespaceId Id, IMetadataStore Metadata, IMaterialStore Material, IKeyProtector Protector, NamespaceOptions Options);
