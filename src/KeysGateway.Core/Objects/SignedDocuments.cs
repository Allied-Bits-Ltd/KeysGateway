using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

using KeysGateway.Core.Protection;
using KeysGateway.Core.Translations;
using KeysGateway.Localization;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// Serializes metadata documents with a MAC that binds the namespace and key:
/// <c>u32 jsonLength | json | mac[32]</c>, MAC = HMAC(K_meta, "doc" || 0 || ns "\n" key "\n" json).
/// </summary>
internal static class SignedDocuments
{
    public static byte[] Sign<T>(NamespaceKeys keys, MetaKey key, T document)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(document, CoreJson.Options);
        byte[] mac = keys.Mac("doc", MacInput(key, json));
        byte[] body = new byte[4 + json.Length + mac.Length];
        BinaryPrimitives.WriteUInt32BigEndian(body, (uint)json.Length);
        json.CopyTo(body, 4);
        mac.CopyTo(body, 4 + json.Length);
        return body;
    }

    public static T Verify<T>(NamespaceKeys keys, MetaKey key, ReadOnlyMemory<byte> body)
    {
        ReadOnlySpan<byte> span = body.Span;
        if (span.Length < 4 + 32)
        {
            throw Corrupt();
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(span);
        if (length != (uint)(span.Length - 4 - 32))
        {
            throw Corrupt();
        }

        ReadOnlySpan<byte> json = span.Slice(4, (int)length);
        if (!keys.VerifyMac("doc", MacInput(key, json), span[(4 + (int)length)..]))
        {
            throw Corrupt();
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json, CoreJson.Options) ?? throw Corrupt();
        }
        catch (JsonException ex)
        {
            throw new GatewayException(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.DocumentMalformed.GetValue(c)), ex);
        }
    }

    private static byte[] MacInput(MetaKey key, ReadOnlySpan<byte> json)
    {
        byte[] prefix = Encoding.UTF8.GetBytes(key.Partition.Namespace.Value + "\n" + key.Key + "\n");
        byte[] input = new byte[prefix.Length + json.Length];
        prefix.CopyTo(input, 0);
        json.CopyTo(input.AsSpan(prefix.Length));
        return input;
    }

    private static GatewayException Corrupt() => new(GatewayError.IntegrityFailure, new LocalizedMessage(c => CoreMessages.DocumentIntegrityFailed.GetValue(c)));
}
