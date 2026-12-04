using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Protection;
using KeysGateway.Storage;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KeysGateway.Core.Protection;

/// <summary>
/// Serializes and protects material records: a fresh 256-bit DEK per record, AES-256-GCM with a
/// 96-bit random nonce and 128-bit tag, the header as AAD, and the DEK wrapped by the namespace key protector.
/// </summary>
/// <remarks>
/// <para>Payload layout (format 1), all integers big-endian:</para>
/// <code>
/// "KGR1" | u16 headerLen | header JSON | u16 provider | u16 keyId | u16 algorithm | u32 wrappedLen | wrapped |
/// nonce[12] | tag[16] | u32 ciphertextLen | ciphertext
/// </code>
/// <para>The plaintext is <c>u32 descriptorLen | descriptor JSON | material</c>. The AES-GCM additional data is the
/// header plus the wrapping provider, key identifier and algorithm.</para>
/// </remarks>
#pragma warning disable S6966 // Writes go to a MemoryStream; asynchronous writes add nothing.
public static class EnvelopeRecord
{
    /// <summary>The record format version.</summary>
    public const int FormatVersion = 1;

    private static readonly byte[] Magic = "KGR1"u8.ToArray();

    /// <summary>Encrypts material into a protected record.</summary>
    /// <param name="header">The header.</param>
    /// <param name="descriptor">The sealed descriptor.</param>
    /// <param name="material">The plaintext material.</param>
    /// <param name="protector">The namespace key protector.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The protected record.</returns>
    public static Task<ProtectedRecord> ProtectAsync(
        EnvelopeHeader header, SealedDescriptor descriptor, ReadOnlyMemory<byte> material, IKeyProtector protector, CancellationToken cancellationToken)
        => ProtectAsync(header, descriptor, material, protector, NullLogger.Instance, cancellationToken);

    /// <summary>Encrypts material into a protected record, logging which key wrapped the data key.</summary>
    /// <param name="header">The header.</param>
    /// <param name="descriptor">The sealed descriptor.</param>
    /// <param name="material">The plaintext material.</param>
    /// <param name="protector">The namespace key protector.</param>
    /// <param name="logger">The logger (Debug: the wrapping key; never material or wrapped keys).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The protected record.</returns>
    public static async Task<ProtectedRecord> ProtectAsync(
        EnvelopeHeader header, SealedDescriptor descriptor, ReadOnlyMemory<byte> material, IKeyProtector protector, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(protector);
        if (header.LengthBytes != material.Length)
        {
            throw new ArgumentException(CoreMessages.HeaderLengthMismatch.CurrentValue, nameof(header));
        }

        using KeyMaterial dek = KeyMaterial.Generate(32);
        WrappedKey wrapped = await protector.WrapAsync(dek.Memory, Context(header), cancellationToken).ConfigureAwait(false);

        byte[] descriptorJson = JsonSerializer.SerializeToUtf8Bytes(descriptor, CoreJson.Options);
        byte[] plaintext = GC.AllocateArray<byte>(4 + descriptorJson.Length + material.Length, pinned: true); // zeroed below; pinned so the GC leaves no copies
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] tag = new byte[16];
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(plaintext, (uint)descriptorJson.Length);
            descriptorJson.CopyTo(plaintext, 4);
            material.Span.CopyTo(plaintext.AsSpan(4 + descriptorJson.Length));
            using AesGcm aes = new(dek.Span, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Aad(header, wrapped));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        byte[] headerJson = JsonSerializer.SerializeToUtf8Bytes(header, CoreJson.Options);
        using MemoryStream ms = new();
        ms.Write(Magic);
        WriteBlock16(ms, headerJson);
        WriteBlock16(ms, Encoding.UTF8.GetBytes(wrapped.ProviderName));
        WriteBlock16(ms, Encoding.UTF8.GetBytes(wrapped.KeyId));
        WriteBlock16(ms, Encoding.UTF8.GetBytes(wrapped.Algorithm));
        WriteBlock32(ms, wrapped.Ciphertext.Span);
        ms.Write(nonce);
        ms.Write(tag);
        WriteBlock32(ms, ciphertext);
        ProtectedRecord result = new(FormatVersion, ms.ToArray());
        logger.LogRecordSealed(header.RecordId, header.ObjectId, header.Kind, header.Namespace, wrapped.ProviderName, wrapped.KeyId, wrapped.Algorithm, result.Payload.Length);
        return result;
    }

    /// <summary>Reads the cleartext header of a record without decrypting it.</summary>
    /// <param name="record">The record.</param>
    /// <returns>The header.</returns>
    /// <exception cref="GatewayException">The record is malformed.</exception>
    public static EnvelopeHeader ReadHeader(ProtectedRecord record) => Parse(record).Header;

    /// <summary>Decrypts a record.</summary>
    /// <param name="record">The record.</param>
    /// <param name="expected">The header the caller expects (from the metadata); every field must match.</param>
    /// <param name="protector">The namespace key protector.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The descriptor and the plaintext material, which the caller must dispose.</returns>
    /// <exception cref="GatewayException">The record is malformed, does not match, or fails authentication.</exception>
    public static Task<(SealedDescriptor Descriptor, KeyMaterial Material)> UnprotectAsync(
        ProtectedRecord record, EnvelopeHeader? expected, IKeyProtector protector, CancellationToken cancellationToken)
        => UnprotectAsync(record, expected, protector, NullLogger.Instance, cancellationToken);

    /// <summary>Decrypts a record, logging which key unwrapped the data key and the outcome of the integrity check.</summary>
    /// <param name="record">The record.</param>
    /// <param name="expected">The header the caller expects (from the metadata); every field must match.</param>
    /// <param name="protector">The namespace key protector.</param>
    /// <param name="logger">The logger (Debug: the unwrapping key and the check outcome; never material or wrapped keys).</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The descriptor and the plaintext material, which the caller must dispose.</returns>
    /// <exception cref="GatewayException">The record is malformed, does not match, or fails authentication.</exception>
    public static async Task<(SealedDescriptor Descriptor, KeyMaterial Material)> UnprotectAsync(
        ProtectedRecord record, EnvelopeHeader? expected, IKeyProtector protector, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(logger);
        try
        {
            (SealedDescriptor descriptor, KeyMaterial material, Parsed parsed) = await OpenAsync(record, expected, protector, logger, cancellationToken).ConfigureAwait(false);
            logger.LogRecordOpened(
                parsed.Header.RecordId, parsed.Header.ObjectId, parsed.Header.Namespace, parsed.Wrapped.ProviderName, parsed.Wrapped.KeyId, parsed.Wrapped.Algorithm);
            return (descriptor, material);
        }
        catch (GatewayException ex)
        {
            logger.LogRecordCheckFailed(expected?.RecordId ?? "-", expected?.Namespace ?? "-", ex.Message);
            throw;
        }
    }

    private static async Task<(SealedDescriptor Descriptor, KeyMaterial Material, Parsed Parsed)> OpenAsync(
        ProtectedRecord record, EnvelopeHeader? expected, IKeyProtector protector, ILogger logger, CancellationToken cancellationToken)
    {
        Parsed parsed = Parse(record);
        if (expected is not null && parsed.Header != expected)
        {
            throw Integrity(new LocalizedMessage(c => CoreMessages.RecordWrongObject.GetValue(c)));
        }

        KeyMaterial dek;
        try
        {
            dek = await protector.UnwrapAsync(parsed.Wrapped, Context(parsed.Header), cancellationToken).ConfigureAwait(false);
        }
        catch (CryptographicException ex)
        {
            logger.LogRecordUnwrapFailed(parsed.Header.RecordId, parsed.Wrapped.ProviderName, parsed.Wrapped.KeyId, ex.GetType().Name);
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.DataKeyUnwrapFailed.GetValue(c)), ex);
        }

        using (dek)
        {
            byte[] plaintext = GC.AllocateArray<byte>(parsed.Ciphertext.Length, pinned: true);
            try
            {
                using AesGcm aes = new(dek.Span, 16);
                aes.Decrypt(parsed.Nonce, parsed.Ciphertext, parsed.Tag, plaintext, Aad(parsed.Header, parsed.Wrapped));
                if (plaintext.Length < 4)
                {
                    throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
                }

                int descriptorLength = (int)Math.Min(BinaryPrimitives.ReadUInt32BigEndian(plaintext), int.MaxValue);
                if (descriptorLength > plaintext.Length - 4)
                {
                    throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
                }

                SealedDescriptor descriptor = JsonSerializer.Deserialize<SealedDescriptor>(plaintext.AsSpan(4, descriptorLength), CoreJson.Options)
                    ?? throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
                int offset = 4 + descriptorLength;
                if (plaintext.Length - offset != parsed.Header.LengthBytes)
                {
                    throw Integrity(new LocalizedMessage(c => CoreMessages.MaterialLengthMismatch.GetValue(c)));
                }

                KeyMaterial material = KeyMaterial.CopyFrom(plaintext.AsSpan(offset));
                return (descriptor, material, parsed);
            }
            catch (AuthenticationTagMismatchException ex)
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RecordAuthenticationFailed.GetValue(c)), ex);
            }
            catch (JsonException ex)
            {
                throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)), ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private static ProtectionContext Context(EnvelopeHeader header)
        => NamespaceId.TryParse(header.Namespace, out NamespaceId ns) && ObjectId.TryParse(header.ObjectId, out _)
            ? new ProtectionContext(ns, "obj:" + header.ObjectId)
            : throw Integrity(new LocalizedMessage(c => CoreMessages.RecordHeaderInvalid.GetValue(c)));

    private static GatewayException Integrity(LocalizedMessage message) => new(GatewayError.IntegrityFailure, message);

    // The AAD covers the header and the identity of the wrapping key, so every byte of the record is authenticated
    // (the wrapped key itself is authenticated by the protector).
    private static byte[] Aad(EnvelopeHeader header, WrappedKey wrapped)
        => [.. header.ToAad(), .. Encoding.UTF8.GetBytes($"|{wrapped.ProviderName}|{wrapped.KeyId}|{wrapped.Algorithm}")];

    private static void WriteBlock16(Stream s, ReadOnlySpan<byte> data)
    {
        if (data.Length > ushort.MaxValue)
        {
            throw new ArgumentException(CoreMessages.BlockTooLarge.CurrentValue, nameof(data));
        }

        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)data.Length);
        s.Write(len);
        s.Write(data);
    }

    private static void WriteBlock32(Stream s, ReadOnlySpan<byte> data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);
        s.Write(data);
    }

    private static Parsed Parse(ProtectedRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.FormatVersion != FormatVersion)
        {
            throw Integrity(new LocalizedMessage(c => CoreMessages.RecordFormatUnsupported.GetValue(c)));
        }

        Reader r = new(record.Payload);
        try
        {
            if (!r.Take(4).SequenceEqual(Magic))
            {
                throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
            }

            EnvelopeHeader header = JsonSerializer.Deserialize<EnvelopeHeader>(r.Block16().Span, CoreJson.Options)
                ?? throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
            string provider = Encoding.UTF8.GetString(r.Block16().Span);
            string keyId = Encoding.UTF8.GetString(r.Block16().Span);
            string algorithm = Encoding.UTF8.GetString(r.Block16().Span);
            ReadOnlyMemory<byte> wrapped = r.Block32();
            ReadOnlyMemory<byte> nonce = r.TakeMemory(12);
            ReadOnlyMemory<byte> tag = r.TakeMemory(16);
            ReadOnlyMemory<byte> ciphertext = r.Block32();
            if (!r.AtEnd)
            {
                throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
            }

            return new Parsed(header, new WrappedKey(provider, keyId, algorithm, wrapped.ToArray()), nonce.ToArray(), tag.ToArray(), ciphertext.ToArray());
        }
        catch (JsonException ex)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)), ex);
        }
    }

    private sealed record Parsed(EnvelopeHeader Header, WrappedKey Wrapped, byte[] Nonce, byte[] Tag, byte[] Ciphertext);

    private sealed class Reader(ReadOnlyMemory<byte> data)
    {
        private int position;

        public bool AtEnd => position == data.Length;

        public ReadOnlySpan<byte> Take(int count) => TakeMemory(count).Span;

        public ReadOnlyMemory<byte> TakeMemory(int count)
        {
            if (count < 0 || count > data.Length - position)
            {
                throw Integrity(new LocalizedMessage(c => CoreMessages.RecordMalformed.GetValue(c)));
            }

            ReadOnlyMemory<byte> slice = data.Slice(position, count);
            position += count;
            return slice;
        }

        public ReadOnlyMemory<byte> Block16() => TakeMemory(BinaryPrimitives.ReadUInt16BigEndian(Take(2)));

        public ReadOnlyMemory<byte> Block32()
        {
            uint length = BinaryPrimitives.ReadUInt32BigEndian(Take(4));
            return TakeMemory(length > int.MaxValue ? -1 : (int)length);
        }
    }
}
