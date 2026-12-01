using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Vectors;

/// <summary>
/// The binary TTLV messages from the OASIS KMIP 1.1 Test Cases (extracted by tools/specgen/extract_hex_vectors.py)
/// must decode and re-encode byte for byte.
/// </summary>
public sealed class OasisBinaryVectorTests
{
    /// <summary>
    /// Messages whose published hex dump is corrupt: both contain the tag bytes 01 42 42 inside an Object Group
    /// structure. The strict decoder must reject them (invalid tag prefix).
    /// </summary>
    private static readonly HashSet<string> KnownErrata = new(StringComparer.Ordinal) { "1.1#132", "1.1#136" };

    internal static IReadOnlyList<(string Id, byte[] Bytes)> LoadVectors()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "TestData", "oasis-1.1-1.2-hex.txt");
        List<(string, byte[])> vectors = [];
        foreach (string line in File.ReadLines(path))
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            string[] parts = line.Split(' ');
            vectors.Add(($"{parts[0]}#{parts[1]}", Convert.FromHexString(parts[2])));
        }

        return vectors;
    }

    [Fact]
    public void Vector_file_contains_hundreds_of_messages()
    {
        Assert.True(LoadVectors().Count >= 400);
    }

    [Fact]
    public void All_vectors_round_trip_byte_for_byte()
    {
        List<string> failures = [];
        foreach ((string id, byte[] bytes) in LoadVectors())
        {
            if (KnownErrata.Contains(id))
            {
                TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvReader.ReadMessage(bytes));
                Assert.Equal(TtlvErrorCode.InvalidTag, ex.ErrorCode);
                continue;
            }

            try
            {
                TtlvItem item = TtlvReader.ReadMessage(bytes);
                if (item.Tag is not (KmipTag.RequestMessage or KmipTag.ResponseMessage))
                {
                    failures.Add($"{id}: unexpected top-level tag {item.Tag}");
                    continue;
                }

                if (!TtlvWriter.Encode(item).AsSpan().SequenceEqual(bytes))
                {
                    failures.Add($"{id}: re-encoding differs");
                }
            }
            catch (TtlvFormatException ex)
            {
                failures.Add($"{id}: {ex.Message}");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    [Fact]
    public void All_vector_tags_are_known()
    {
        HashSet<uint> known = [.. Enum.GetValues<KmipTag>().Select(t => (uint)t)];
        HashSet<string> unknown = [];
        foreach ((string id, byte[] bytes) in LoadVectors().Where(v => !KnownErrata.Contains(v.Id)))
        {
            Walk(TtlvReader.ReadMessage(bytes), id);
        }

        Assert.True(unknown.Count == 0, string.Join(Environment.NewLine, unknown));

        void Walk(TtlvItem item, string id)
        {
            if (!known.Contains((uint)item.Tag))
            {
                unknown.Add($"{id}: 0x{(uint)item.Tag:X6}");
            }

            foreach (TtlvItem child in item.Children)
            {
                Walk(child, id);
            }
        }
    }

    /// <summary>
    /// Structure-aware random mutation of real messages ("fuzz smoke test"): the decoder must either succeed or throw
    /// <see cref="TtlvFormatException"/>, never anything else, and must not hang.
    /// </summary>
    [Fact]
    public void Mutated_vectors_fail_only_with_format_errors()
    {
        Random random = new(20261129);
        IReadOnlyList<(string Id, byte[] Bytes)> vectors = LoadVectors();
        int decoded = 0, rejected = 0;
        foreach ((string _, byte[] original) in vectors)
        {
            for (int round = 0; round < 40; round++)
            {
                byte[] mutated = Mutate(original, random);
                try
                {
                    TtlvItem item = TtlvReader.Read(mutated);
                    _ = TtlvWriter.Encode(item);
                    decoded++;
                }
                catch (TtlvFormatException)
                {
                    rejected++;
                }
            }
        }

        Assert.True(decoded + rejected == vectors.Count * 40);
        Assert.True(rejected > 0);
    }

    internal static byte[] Mutate(byte[] original, Random random)
    {
        byte[] data = (byte[])original.Clone();
        switch (random.Next(6))
        {
            case 0: // flip a random bit
                data[random.Next(data.Length)] ^= (byte)(1 << random.Next(8));
                return data;
            case 1: // truncate
                return data[..random.Next(data.Length)];
            case 2: // corrupt a length field of some item header (8-byte aligned positions)
            {
                int header = random.Next(data.Length / 8) * 8;
                if (header + 8 <= data.Length)
                {
                    data[header + 4 + random.Next(4)] = (byte)random.Next(256);
                }

                return data;
            }

            case 3: // corrupt a type byte
            {
                int header = random.Next(data.Length / 8) * 8;
                data[Math.Min(header + 3, data.Length - 1)] = (byte)random.Next(16);
                return data;
            }

            case 4: // append garbage
                return [.. data, .. Enumerable.Range(0, random.Next(1, 16)).Select(_ => (byte)random.Next(256))];
            default: // duplicate a slice
            {
                int start = random.Next(data.Length);
                int length = random.Next(Math.Min(64, data.Length - start) + 1);
                return [.. data[..start], .. data.AsSpan(start, length).ToArray(), .. data[start..]];
            }
        }
    }
}
