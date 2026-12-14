using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Core.Protection;

/// <summary>
/// The sealed descriptor stored, encrypted, inside every material record. It allows the
/// metadata to be rebuilt if the metadata store is lost. In normal operation the metadata store is authoritative.
/// </summary>
public sealed record SealedDescriptor
{
    /// <summary>Gets the descriptor format version.</summary>
    public int Format { get; init; } = 1;

    /// <summary>Gets the creation time.</summary>
    public DateTimeOffset Created { get; init; }

    /// <summary>Gets the lifecycle state at creation.</summary>
    public ObjectState InitialState { get; init; }

    /// <summary>Gets the names given at creation.</summary>
    public IReadOnlyList<string> Names { get; init; } = [];

    /// <summary>Gets the object groups given at creation.</summary>
    public IReadOnlyList<string> Groups { get; init; } = [];

    /// <summary>Gets the cryptographic length in bits, if any.</summary>
    public int? LengthBits { get; init; }

    /// <summary>Gets the usage mask, if any.</summary>
    public int? UsageMask { get; init; }

    /// <summary>Gets the KV mount for KV secret versions.</summary>
    public string? KvMount { get; init; }

    /// <summary>Gets the KV path for KV secret versions.</summary>
    public string? KvPath { get; init; }

    /// <summary>Gets the KV version number for KV secret versions.</summary>
    public int? KvVersion { get; init; }

    /// <summary>Gets the Transit mount for Transit key versions.</summary>
    public string? TransitMount { get; init; }

    /// <summary>Gets the Transit key name for Transit key versions.</summary>
    public string? TransitKey { get; init; }

    /// <summary>Gets the Transit key version number for Transit key versions.</summary>
    public int? TransitVersion { get; init; }

    /// <summary>
    /// Gets the generation of the Transit key for Transit key versions: deleting a key and creating the name again starts
    /// the next generation. A rebuild restores the highest generation of each name.
    /// </summary>
    public int? TransitGeneration { get; init; }

    /// <summary>Gets the Transit key type name for Transit key versions; it fixes the split of the material.</summary>
    public string? TransitKeyType { get; init; }
}
