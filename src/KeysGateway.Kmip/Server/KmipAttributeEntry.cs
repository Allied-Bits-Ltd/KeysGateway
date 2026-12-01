using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// A KMIP attribute in protocol-neutral form: its specification name (or custom name such as "x-app"), index and
/// value item. KMIP 1.x carries attributes as Attribute structures; KMIP 2.x as tagged items inside Attributes.
/// </summary>
/// <param name="Name">The attribute name.</param>
/// <param name="Index">The attribute index (0 for the first instance).</param>
/// <param name="Value">The value item. Its tag is not significant.</param>
public sealed record KmipAttributeEntry(string Name, int Index, TtlvItem Value);
