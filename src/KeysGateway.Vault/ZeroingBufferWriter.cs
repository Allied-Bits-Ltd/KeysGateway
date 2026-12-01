using System.Buffers;
using System.Security.Cryptography;

namespace KeysGateway.Vault;

/// <summary>
/// A growable buffer for request and response bodies that may carry secret values: its arrays are pinned, every array
/// it outgrows is zeroed, and the last one is zeroed on <see cref="Dispose"/> (a <see cref="MemoryStream"/> abandons
/// its old arrays unzeroed when it grows).
/// </summary>
internal sealed class ZeroingBufferWriter : IBufferWriter<byte>, IDisposable
{
    private byte[] buffer;
    private int written;

    public ZeroingBufferWriter(int initialCapacity = 4096) => buffer = GC.AllocateArray<byte>(Math.Max(256, initialCapacity), pinned: true);

    /// <summary>Gets the bytes written so far.</summary>
    public ReadOnlyMemory<byte> WrittenMemory => buffer.AsMemory(0, written);

    /// <summary>Gets the number of bytes written.</summary>
    public int WrittenCount => written;

    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, buffer.Length - written);
        written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return buffer.AsMemory(written);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return buffer.AsSpan(written);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(buffer);
        written = 0;
    }

    private void Ensure(int sizeHint)
    {
        int needed = Math.Max(sizeHint, 1);
        if (buffer.Length - written >= needed)
        {
            return;
        }

        byte[] next = GC.AllocateArray<byte>(Math.Max(buffer.Length * 2, written + needed), pinned: true);
        buffer.AsSpan(0, written).CopyTo(next);
        CryptographicOperations.ZeroMemory(buffer);
        buffer = next;
    }
}
