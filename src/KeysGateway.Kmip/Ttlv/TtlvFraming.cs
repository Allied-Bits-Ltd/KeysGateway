using System.Buffers.Binary;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Message framing on a byte stream: every KMIP message is one top-level TTLV structure whose total size is
/// known from its 8-byte header (KMIP 1.4 section 9.1; KMIP 2.x section 10).
/// </summary>
public static class TtlvFraming
{
    /// <summary>The size of a TTLV item header: 3-byte tag, 1-byte type, 4-byte length.</summary>
    public const int HeaderLength = 8;

    /// <summary>
    /// Validates a message header and returns the total message length, before any body bytes are read or allocated.
    /// </summary>
    /// <param name="header">The first 8 bytes of the message.</param>
    /// <param name="maxMessageSize">The maximum total message size, including the header.</param>
    /// <returns>The total message length, including the header.</returns>
    /// <exception cref="TtlvFormatException">The header is invalid or the message is too large.</exception>
    public static int GetMessageLength(ReadOnlySpan<byte> header, int maxMessageSize)
    {
        if (header.Length < HeaderLength)
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, header.Length);
        }

        if (header[0] != 0x42 && header[0] != 0x54)
        {
            throw new TtlvFormatException(TtlvErrorCode.InvalidTag, 0);
        }

        if (header[3] != (byte)TtlvType.Structure)
        {
            throw new TtlvFormatException(TtlvErrorCode.NotAStructure, 3);
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(4, 4));
        if (length % 8 != 0)
        {
            throw new TtlvFormatException(TtlvErrorCode.InvalidLength, 4);
        }

        if (length > (uint)Math.Max(0, maxMessageSize - HeaderLength))
        {
            throw new TtlvFormatException(TtlvErrorCode.MessageTooLarge, 4);
        }

        return HeaderLength + (int)length;
    }

    /// <summary>
    /// Reads one complete message from a stream. Returns <see langword="null"/> if the stream ends cleanly before
    /// the first header byte.
    /// </summary>
    /// <param name="stream">The stream.</param>
    /// <param name="maxMessageSize">The maximum total message size, including the header.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>
    /// The complete encoded message, or <see langword="null"/> at end of stream. The buffer may contain key material:
    /// the caller must zero it (for example with <c>CryptographicOperations.ZeroMemory</c>) once it has been decoded.
    /// Callers must also bound the time a peer may take to send a message (read timeouts), because the buffer for the
    /// declared size is allocated before the body arrives.
    /// </returns>
    /// <exception cref="TtlvFormatException">The header is invalid, the message is too large, or the stream ends mid-message.</exception>
    public static ValueTask<byte[]?> ReadMessageAsync(Stream stream, int maxMessageSize, CancellationToken cancellationToken)
        => ReadMessageAsync(stream, maxMessageSize, Timeout.InfiniteTimeSpan, cancellationToken, cancellationToken);

    /// <summary>
    /// Reads one complete message with two deadlines: <paramref name="idleToken"/> bounds the wait for the first byte (an
    /// idle connection), and once it has arrived the rest of the message must follow within
    /// <paramref name="messageTimeout"/> (a slow sender cannot stretch one message over the idle timeout).
    /// </summary>
    /// <param name="stream">The stream.</param>
    /// <param name="maxMessageSize">The maximum total message size, including the header.</param>
    /// <param name="messageTimeout">The time allowed from the first byte to the last.</param>
    /// <param name="idleToken">Cancelled when the connection has been idle too long.</param>
    /// <param name="stoppingToken">Cancelled at shutdown; also applies while the message is being read.</param>
    /// <returns>The complete encoded message, or <see langword="null"/> at end of stream (see the other overload).</returns>
    /// <exception cref="TtlvFormatException">The header is invalid, the message is too large, or the stream ends mid-message.</exception>
    /// <exception cref="OperationCanceledException">A deadline passed.</exception>
    public static async ValueTask<byte[]?> ReadMessageAsync(Stream stream, int maxMessageSize, TimeSpan messageTimeout, CancellationToken idleToken, CancellationToken stoppingToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] header = new byte[HeaderLength];
        int read = await stream.ReadAsync(header.AsMemory(0, 1), idleToken).ConfigureAwait(false);
        if (read == 0)
        {
            return null;
        }

        using CancellationTokenSource message = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        message.CancelAfter(messageTimeout);
        while (read < HeaderLength)
        {
            int n = await stream.ReadAsync(header.AsMemory(read), message.Token).ConfigureAwait(false);
            if (n == 0)
            {
                throw new TtlvFormatException(TtlvErrorCode.Truncated, read);
            }

            read += n;
        }

        int total = GetMessageLength(header, maxMessageSize);
        byte[] body = new byte[total];
        header.CopyTo(body, 0);
        try
        {
            await stream.ReadExactlyAsync(body.AsMemory(HeaderLength), message.Token).ConfigureAwait(false);
        }
        catch (EndOfStreamException)
        {
            throw new TtlvFormatException(TtlvErrorCode.Truncated, HeaderLength);
        }

        return body;
    }
}
