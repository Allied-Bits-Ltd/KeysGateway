using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Protection;

/// <summary>
/// The cleartext header of a protected-material record. It is authenticated (it is the AES-GCM additional data) but
/// not encrypted, so the metadata-rebuild tool can verify a record without the metadata store.
/// </summary>
/// <param name="Namespace">The namespace.</param>
/// <param name="ObjectId">The object the record belongs to.</param>
/// <param name="RecordId">The record identifier.</param>
/// <param name="Kind">The object kind.</param>
/// <param name="Algorithm">The material algorithm, for example "AES", or empty.</param>
/// <param name="LengthBytes">The material length in bytes.</param>
public sealed record EnvelopeHeader(string Namespace, string ObjectId, string RecordId, ManagedObjectKind Kind, string Algorithm, int LengthBytes)
{
    /// <summary>Returns the canonical additional authenticated data.</summary>
    /// <returns>The AAD bytes.</returns>
    public byte[] ToAad()
        => Encoding.UTF8.GetBytes($"kg/1|{Namespace}|{ObjectId}|{RecordId}|{(int)Kind}|{Algorithm}|{LengthBytes}");
}
