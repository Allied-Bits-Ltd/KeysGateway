using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// An entry of the name index: <c>name:{hash}:g{generation}</c> → object.
/// </summary>
/// <param name="Uid">The object that claimed the name.</param>
/// <param name="Generation">The generation.</param>
internal sealed record NameIndexEntry(string Uid, int Generation);
