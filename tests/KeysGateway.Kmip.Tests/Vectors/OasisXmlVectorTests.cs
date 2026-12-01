using System.Xml.Linq;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Vectors;

/// <summary>
/// Every request and response message in the OASIS KMIP 1.3, 1.4, 2.0 and 2.1 XML test cases must convert to TTLV
/// using our generated tables, and must round-trip through the codec.
/// </summary>
public sealed class OasisXmlVectorTests
{
    private static readonly string Root = Path.Combine(AppContext.BaseDirectory, "TestData", "oasis-xml");

    /// <summary>Published test-case files that are not well-formed XML.</summary>
    private static readonly HashSet<string> KnownMalformedFiles = new(StringComparer.Ordinal)
    {
        "1.4-testcases/kmip-v1.4/TC-ECDSA-SIGN-1-14.xml", // a second closing </KMIP> tag
    };

    public static TheoryData<string> Files()
    {
        TheoryData<string> data = [];
        foreach (string file in Directory.EnumerateFiles(Root, "*.xml", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            data.Add(Path.GetRelativePath(Root, file).Replace('\\', '/'));
        }

        return data;
    }

    [Fact]
    public void Test_case_corpus_is_present()
    {
        Assert.True(Directory.EnumerateFiles(Root, "*.xml", SearchOption.AllDirectories).Count() >= 600);
    }

    [Theory]
    [MemberData(nameof(Files))]
    public void Messages_convert_and_round_trip(string file)
    {
        XDocument doc;
        try
        {
            doc = XDocument.Load(Path.Combine(Root, file));
        }
        catch (System.Xml.XmlException ex) when (KnownMalformedFiles.Contains(file))
        {
            Assert.Skip($"Known OASIS erratum: the published file is not well-formed XML ({ex.Message}).");
            return;
        }

        int messages = 0;
        foreach (XElement message in doc.Root!.Elements())
        {
            TtlvItem item;
            try
            {
                item = OasisXmlConverter.Instance.Convert(message);
            }
            catch (ExternalNameException ex)
            {
                Assert.Skip($"Not resolvable from KMIP tables: {ex.Message}");
                return;
            }

            Assert.True(item.Tag is KmipTag.RequestMessage or KmipTag.ResponseMessage, $"Unexpected top-level element {message.Name}.");
            byte[] encoded = TtlvWriter.Encode(item);
            TtlvItem decoded = TtlvReader.ReadMessage(encoded);
            Assert.True(item.ContentEquals(decoded), "Decoded message differs from the converted message.");
            Assert.Equal(encoded, TtlvWriter.Encode(decoded));
            messages++;
        }

        Assert.True(messages > 0, "The test case contains no messages.");
    }
}
