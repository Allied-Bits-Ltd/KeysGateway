using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// The wrapped namespace root key, stored under <c>ns:root</c>. Its integrity comes from the protector's
/// authenticated wrapping (the context binds the namespace), so it carries no MAC.
/// </summary>
internal sealed record RootKeyDocument(string Provider, string KeyId, string Algorithm, string Ciphertext, DateTimeOffset Created);
