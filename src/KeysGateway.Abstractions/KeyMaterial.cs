using System.Security.Cryptography;

namespace KeysGateway;

/// <summary>
/// Plaintext key material held in a pinned buffer that is zeroed on <see cref="Dispose"/>.
/// </summary>
/// <remarks>
/// <para>Pinning prevents the garbage collector from leaving copies of the material behind when it compacts the heap.
/// Copies made by other components (cloud SDKs, TLS buffers, base64 strings) cannot be controlled; see the threat model.</para>
/// <para>This type never prints its contents: <see cref="ToString"/> returns only the length.</para>
/// <para><b>Ownership:</b> the creator owns the instance and must dispose it. Spans and memory obtained from it are
/// borrowed and must not be used after disposal; the owner must not dispose while another thread still uses them.
/// A finalizer zeroes the buffer if the owner forgets to dispose.</para>
/// </remarks>
public sealed class KeyMaterial : IDisposable
{
    private readonly byte[] buffer;
    private volatile bool disposed;

    private KeyMaterial(int length)
    {
        // Zeroed allocation: an uninitialized pinned array could contain stale data, including other keys.
        buffer = GC.AllocateArray<byte>(length, pinned: true);
    }

    /// <summary>
    /// Finalizes an instance of the <see cref="KeyMaterial"/> class.
    /// </summary>
    /// <remarks>Zeroes the material if the owner did not dispose it.</remarks>
#pragma warning disable MA0055 // A finalizer is the last line of defence for undisposed plaintext.
    ~KeyMaterial()
    {
        CryptographicOperations.ZeroMemory(buffer);
    }
#pragma warning restore MA0055

    /// <summary>Gets the length of the material in bytes.</summary>
    public int Length => buffer.Length;

    /// <summary>Gets the material. Throws after <see cref="Dispose"/>.</summary>
    public ReadOnlySpan<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return buffer;
        }
    }

    /// <summary>Gets the material as memory. Throws after <see cref="Dispose"/>. The memory must not be used after disposal.</summary>
    public ReadOnlyMemory<byte> Memory
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return buffer;
        }
    }

    /// <summary>Copies material into a new pinned buffer.</summary>
    /// <param name="source">The material.</param>
    /// <returns>The pinned copy.</returns>
    public static KeyMaterial CopyFrom(ReadOnlySpan<byte> source)
    {
        KeyMaterial material = new(source.Length);
        source.CopyTo(material.buffer);
        return material;
    }

    /// <summary>Creates new random material from the operating system's CSPRNG.</summary>
    /// <param name="length">The length in bytes.</param>
    /// <returns>The material.</returns>
    public static KeyMaterial Generate(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        KeyMaterial material = new(length);
        RandomNumberGenerator.Fill(material.buffer);
        return material;
    }

    /// <summary>
    /// Creates material by letting <paramref name="fill"/> write directly into the pinned buffer, avoiding an intermediate copy.
    /// </summary>
    /// <param name="length">The length in bytes.</param>
    /// <param name="fill">Writes the material into the span.</param>
    /// <returns>The material.</returns>
    public static KeyMaterial Create(int length, SpanAction fill)
    {
        ArgumentNullException.ThrowIfNull(fill);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        KeyMaterial material = new(length);
        try
        {
            fill(material.buffer);
            return material;
        }
        catch
        {
            material.Dispose();
            throw;
        }
    }

    /// <summary>Compares the material with another value in constant time.</summary>
    /// <param name="other">The other value.</param>
    /// <returns><see langword="true"/> if both are identical.</returns>
    public bool FixedTimeEquals(ReadOnlySpan<byte> other) => CryptographicOperations.FixedTimeEquals(Span, other);

    /// <summary>Zeroes the material.</summary>
    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            CryptographicOperations.ZeroMemory(buffer);
            GC.SuppressFinalize(this);
        }
    }

    /// <inheritdoc/>
    public override string ToString() => $"KeyMaterial({buffer.Length} bytes)";

    /// <summary>Writes material into a span.</summary>
    /// <param name="destination">The destination.</param>
    public delegate void SpanAction(Span<byte> destination);
}
