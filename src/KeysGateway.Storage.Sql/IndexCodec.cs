using System.Buffers.Binary;
using System.Text;
using KeysGateway.Storage.Sql.Translations;

namespace KeysGateway.Storage.Sql;

/// <summary>
/// Encodes the index fields of a document for the <c>idx</c> column: a format byte, a field count, then
/// length-prefixed UTF-8 field names and values, all lengths big-endian 32-bit.
/// </summary>
internal static class IndexCodec
{
    private const byte Format = 1;

    public static byte[] Encode(IReadOnlyList<KeyValuePair<string, string>> fields)
    {
        int size = 1 + 4;
        foreach (KeyValuePair<string, string> field in fields)
        {
            size += 8 + Encoding.UTF8.GetByteCount(field.Key) + Encoding.UTF8.GetByteCount(field.Value);
        }

        byte[] buffer = new byte[size];
        buffer[0] = Format;
        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(1), fields.Count);
        int offset = 5;
        foreach (KeyValuePair<string, string> field in fields)
        {
            offset = WriteString(buffer, offset, field.Key);
            offset = WriteString(buffer, offset, field.Value);
        }

        return buffer;
    }

    public static Dictionary<string, string> Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length < 5 || data[0] != Format)
        {
            throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
        }

        int count = BinaryPrimitives.ReadInt32BigEndian(data[1..]);
        if (count < 0 || count > (data.Length - 5) / 8)
        {
            throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
        }

        Dictionary<string, string> fields = new(count, StringComparer.Ordinal);
        int offset = 5;
        for (int i = 0; i < count; i++)
        {
            string key = ReadString(data, ref offset);
            string value = ReadString(data, ref offset);
            if (!fields.TryAdd(key, value))
            {
                throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
            }
        }

        if (offset != data.Length)
        {
            throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
        }

        return fields;
    }

    private static int WriteString(byte[] buffer, int offset, string value)
    {
        int length = Encoding.UTF8.GetBytes(value, buffer.AsSpan(offset + 4));
        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset), length);
        return offset + 4 + length;
    }

    private static string ReadString(ReadOnlySpan<byte> data, ref int offset)
    {
        if (data.Length - offset < 4)
        {
            throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
        }

        int length = BinaryPrimitives.ReadInt32BigEndian(data[offset..]);
        offset += 4;
        if (length < 0 || length > data.Length - offset)
        {
            throw new InvalidDataException(SqlStorageMessages.StoredIndexMalformed.CurrentValue);
        }

        string value = Encoding.UTF8.GetString(data.Slice(offset, length));
        offset += length;
        return value;
    }
}
