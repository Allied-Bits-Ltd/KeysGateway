using System.Buffers.Binary;
using System.Diagnostics;

using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Tests.Server;
using KeysGateway.Kmip.Tests.Vectors;
using KeysGateway.Kmip.Ttlv;

using static KeysGateway.Kmip.Tests.Server.KmipTestHost;

namespace KeysGateway.Kmip.Tests.Ttlv;

/// <summary>
/// Structure-aware fuzzing of the whole KMIP engine: mutated real request messages go through
/// <see cref="KmipEngine.ProcessAsync"/>, which must always return a decodable Response Message, never throw, and never
/// take long. The decoder alone must fail only with <see cref="TtlvFormatException"/>.
/// </summary>
/// <remarks>
/// A short run is part of the normal suite. Set <c>KEYSGATEWAY_FUZZ_ITERATIONS</c> (and optionally
/// <c>KEYSGATEWAY_FUZZ_SEED</c>) for a long run.
/// </remarks>
public sealed class EngineFuzzTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 1))];

    private static readonly uint[] InterestingEnums = [0, 1, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, .. Enum.GetValues<KmipOperation>().Select(o => (uint)o)];

    [Fact]
    public async Task Mutated_requests_always_get_a_response_and_never_throw()
    {
        int iterations = int.TryParse(Environment.GetEnvironmentVariable("KEYSGATEWAY_FUZZ_ITERATIONS"), out int n) ? n : 3000;
        int seed = int.TryParse(Environment.GetEnvironmentVariable("KEYSGATEWAY_FUZZ_SEED"), out int s) ? s : 4703;
        Random random = new(seed);

        const GatewayPermissions all = GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes;
        using KmipTestHost host = new(all, new Core.Objects.NamespaceOptions { AllowDestroy = true });
        TtlvItem registered = await host.SendAsync(Request(KmipVersion.V14, [PgTdeRegister("fuzz-seed", Key)]));
        string uid = BatchItems(registered)[0].Find(KmipTag.ResponsePayload)!.Find(KmipTag.UniqueIdentifier)!.TextValue;

        List<byte[]> corpus = [.. Corpus(uid).Select(TtlvWriter.Encode), .. OasisBinaryVectorTests.LoadVectors().Select(v => v.Bytes)];
        KmipConnectionContext connection = host.Connection;
        TimeSpan slowest = TimeSpan.Zero;
        int decoded = 0;
        for (int i = 0; i < iterations; i++)
        {
            byte[] input = Mutate(corpus[random.Next(corpus.Count)], random);

            try
            {
                TtlvReader.Read(input);
                decoded++;
            }
            catch (TtlvFormatException)
            {
                // expected for most mutations
            }

            long started = Stopwatch.GetTimestamp();
            byte[] response;
            try
            {
                response = await host.Engine.ProcessAsync(input, connection, TestContext.Current.CancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Assert.Fail($"Seed {seed}, iteration {i}: the engine threw {ex.GetType().Name}: {ex.Message}\nInput: {Convert.ToHexString(input)}");
                throw;
            }

            TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
            slowest = elapsed > slowest ? elapsed : slowest;
            TtlvItem decodedResponse = TtlvReader.Read(response);
            Assert.Equal(KmipTag.ResponseMessage, decodedResponse.Tag);
            Assert.NotEmpty(decodedResponse.FindAll(KmipTag.BatchItem));
        }

        TestContext.Current.SendDiagnosticMessage($"engine fuzz: seed {seed}, {iterations} inputs, {decoded} decodable, slowest {slowest.TotalMilliseconds:F1} ms");
        Assert.True(slowest < TimeSpan.FromSeconds(2), $"An input took {slowest.TotalMilliseconds:F0} ms.");
    }

    // Real request shapes for every handler, in both protocol generations.
    private static IEnumerable<TtlvItem> Corpus(string uid)
    {
        TtlvItem id = TtlvItem.TextString(KmipTag.UniqueIdentifier, uid);
        foreach (KmipVersion version in (KmipVersion[])[KmipVersion.V14, KmipVersion.V20])
        {
            yield return Request(version, [PgTdeRegister("a", Key)]);
            yield return Request(version, [PgTdeLocate("a")]);
            yield return Request(version, [Item(KmipOperation.Get, id)]);
            yield return Request(version, [Item(KmipOperation.GetAttributes, id)]);
            yield return Request(version, [Item(KmipOperation.GetAttributeList, id)]);
            yield return Request(version, [Item(KmipOperation.Activate, id)]);
            yield return Request(version, [Item(KmipOperation.Destroy, id)]);
            yield return Request(version, [Item(KmipOperation.Query, TtlvItem.Enumeration(KmipTag.QueryFunction, 1), TtlvItem.Enumeration(KmipTag.QueryFunction, 3))]);
            yield return Request(version, [Item(KmipOperation.DiscoverVersions)]);
            yield return Request(version, [PgTdeLocate("a"), Item(KmipOperation.Get, id), Item(KmipOperation.GetAttributes, id)]);
        }
    }

    private static byte[] Mutate(byte[] original, Random random)
    {
        byte[] data = OasisBinaryVectorTests.Mutate(original, random);
        int extra = random.Next(3);
        for (int k = 0; k < extra && data.Length >= 16; k++)
        {
            int header = random.Next(data.Length / 8) * 8;
            if (header + 8 > data.Length)
            {
                continue;
            }

            switch (random.Next(4))
            {
                case 0: // a real tag in a different place
                    BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(header), (BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(header)) & 0xFF) | ((uint)Enum.GetValues<KmipTag>()[random.Next(Enum.GetValues<KmipTag>().Length)] << 8));
                    break;
                case 1 when header + 12 <= data.Length: // an interesting enumeration / integer value
                    BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(header + 8), InterestingEnums[random.Next(InterestingEnums.Length)]);
                    break;
                case 2: // a huge or zero length
                    BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(header + 4), random.Next(2) == 0 ? 0u : 0xFFFFFFF8u);
                    break;
                default: // a random type
                    data[header + 3] = (byte)random.Next(0, 12);
                    break;
            }
        }

        return data;
    }
}
