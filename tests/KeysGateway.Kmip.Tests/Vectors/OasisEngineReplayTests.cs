using System.Globalization;
using System.Xml.Linq;

using KeysGateway.Core.Objects;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Server;
using KeysGateway.Kmip.Tests.Server;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Vectors;

/// <summary>
/// Replays OASIS profile test cases against the real engine. Server-assigned identifiers replace the
/// <c>$UNIQUE_IDENTIFIER_n</c> placeholders as the responses arrive. For every batch item the operation, result status
/// and result reason must match; for successful items the Object Type, the attribute values the test case reports for
/// State, Name, Object Group, Description and Revocation Reason, and the Located Items count must match too. Result
/// messages, time stamps and attributes the gateway does not report (for example Digest) are not compared.
/// </summary>
/// <remarks>
/// Only test cases whose objects the gateway supports (symmetric keys, secret data, opaque objects) are listed. The
/// baseline test-harness operations Interop and Log are not part of the gateway and their messages are skipped.
/// Not replayable: BL-M-2/3 (Check), BL-M-4 (Protect Stop Date and date-range Locate, refused as unsupported),
/// BL-M-6 to BL-M-13 and the asymmetric/certificate profiles (object types the gateway does not store).
/// </remarks>
public sealed class OasisEngineReplayTests
{
    private static readonly string Root = Path.Combine(AppContext.BaseDirectory, "TestData", "oasis-xml");

    private static readonly HashSet<string> HarnessOperations = new(StringComparer.Ordinal) { "Interop", "Log" };

    private static readonly HashSet<string> ComparedAttributes = new(StringComparer.Ordinal)
    {
        "State", "Name", "ObjectGroup", "Object Group", "Description", "RevocationReason", "Revocation Reason", "ObjectType", "Object Type",
    };

    public static TheoryData<string> Cases() =>
    [
        "1.4-profiles/kmip-v1.4/mandatory/SKLC-M-1-14.xml",
        "1.4-profiles/kmip-v1.4/mandatory/SKLC-M-2-14.xml",
        "1.4-profiles/kmip-v1.4/mandatory/SKLC-M-3-14.xml",
        "1.4-profiles/kmip-v1.4/mandatory/OMOS-M-1-14.xml",
        "2.0-profiles/kmip-v2.0/mandatory/SKLC-M-1-20.xml",
        "2.0-profiles/kmip-v2.0/mandatory/SKLC-M-2-20.xml",
        "2.0-profiles/kmip-v2.0/mandatory/SKLC-M-3-20.xml",
        "2.0-profiles/kmip-v2.0/mandatory/OMOS-M-1-20.xml",
        "2.0-profiles/kmip-v2.0/mandatory/BL-M-1-20.xml",
        "2.0-profiles/kmip-v2.0/mandatory/BL-M-5-20.xml",
    ];

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task Test_case_replays_against_the_engine(string file)
    {
        using KmipTestHost host = new(
            GatewayPermissions.DatabaseClient | GatewayPermissions.Lifecycle | GatewayPermissions.Destroy | GatewayPermissions.ModifyAttributes,
            new NamespaceOptions { AllowDestroy = true });
        XElement[] messages = [.. XDocument.Load(Path.Combine(Root, file)).Root!.Elements()];
        Dictionary<string, string> uids = new(StringComparer.Ordinal);
        int compared = 0;

        for (int m = 0; m + 1 < messages.Length; m += 2)
        {
            XElement request = new(messages[m]);
            XElement expected = messages[m + 1];
            Assert.Equal("RequestMessage", request.Name.LocalName);
            Assert.Equal("ResponseMessage", expected.Name.LocalName);
            if (request.Elements("BatchItem").All(b => HarnessOperations.Contains(Value(b.Element("Operation")))))
            {
                continue;
            }

            foreach (XAttribute value in request.Descendants().Attributes("value").Where(a => a.Value.StartsWith("$UNIQUE_IDENTIFIER_", StringComparison.Ordinal)))
            {
                value.Value = uids.TryGetValue(value.Value, out string? uid) ? uid : throw new InvalidOperationException($"{value.Value} is used before it is assigned.");
            }

            TtlvItem response = await host.SendAsync(OasisXmlConverter.Instance.Convert(request));
            IReadOnlyList<TtlvItem> actual = KmipTestHost.BatchItems(response);
            XElement[] want = [.. expected.Elements("BatchItem")];
            Assert.True(want.Length == actual.Count, $"{Where(m)}: expected {want.Length} batch item(s), got {actual.Count}.");
            for (int i = 0; i < want.Length; i++)
            {
                CompareItem(Where(m) + $" item {i}", want[i], actual[i], uids);
                compared++;
            }
        }

        Assert.True(compared > 0, "Nothing was compared.");

        string Where(int index) => $"{file} message {(index / 2) + 1}";
    }

    private static void CompareItem(string where, XElement want, TtlvItem actual, Dictionary<string, string> uids)
    {
        string operation = Value(want.Element("Operation"));
        Assert.True(Enum.Parse<KmipOperation>(operation) == (KmipOperation)actual.Find(KmipTag.Operation)!.EnumerationValue, $"{where}: operation differs.");
        string status = Value(want.Element("ResultStatus"));
        KmipResultStatus actualStatus = (KmipResultStatus)actual.Find(KmipTag.ResultStatus)!.EnumerationValue;
        string? actualMessage = actual.Find(KmipTag.ResultMessage)?.TextValue;
        Assert.True(
            Enum.Parse<KmipResultStatus>(status) == actualStatus,
            $"{where} ({operation}): expected {status}, got {actualStatus} {(KmipResultReason?)actual.Find(KmipTag.ResultReason)?.EnumerationValue} '{actualMessage}'.");
        if (want.Element("ResultReason") is { } reason)
        {
            KmipResultReason actualReason = (KmipResultReason)actual.Find(KmipTag.ResultReason)!.EnumerationValue;
            Assert.True(Enum.Parse<KmipResultReason>(Value(reason)) == actualReason, $"{where} ({operation}): expected reason {Value(reason)}, got {actualReason} '{actualMessage}'.");
        }

        if (want.Element("ResponsePayload") is not { } payload)
        {
            return;
        }

        TtlvItem actualPayload = actual.Find(KmipTag.ResponsePayload) ?? throw new InvalidOperationException($"{where}: the response has no payload.");
        if (payload.Element("UniqueIdentifier") is { } uidElement && !operation.Equals("Locate", StringComparison.Ordinal))
        {
            string placeholder = Value(uidElement);
            string actualUid = actualPayload.Find(KmipTag.UniqueIdentifier)!.TextValue;
            if (placeholder.StartsWith("$UNIQUE_IDENTIFIER_", StringComparison.Ordinal))
            {
                if (uids.TryGetValue(placeholder, out string? known))
                {
                    Assert.True(known == actualUid, $"{where}: Unique Identifier differs.");
                }
                else
                {
                    uids[placeholder] = actualUid;
                }
            }
        }

        if (payload.Element("ObjectType") is { } objectType)
        {
            Assert.Equal(OasisXmlConverter.Instance.Convert(objectType).EnumerationValue, actualPayload.Find(KmipTag.ObjectType)!.EnumerationValue);
        }

        if (payload.Element("LocatedItems") is { } located)
        {
            Assert.Equal(int.Parse(Value(located), CultureInfo.InvariantCulture), actualPayload.Find(KmipTag.LocatedItems)!.IntegerValue);
        }

        if (operation == "Locate")
        {
            Assert.Equal(payload.Elements("UniqueIdentifier").Count(), actualPayload.FindAll(KmipTag.UniqueIdentifier).Count());
        }

        CompareAttributes(where, payload, actualPayload);
    }

    private static void CompareAttributes(string where, XElement payload, TtlvItem actualPayload)
    {
        // KMIP 1.x: Attribute structures; KMIP 2.x: one Attributes structure.
        List<(string Name, XElement Value)> expected = [];
        foreach (XElement attr in payload.Elements("Attribute"))
        {
            expected.Add((Value(attr.Element("AttributeName")), attr.Element("AttributeValue")!));
        }

        foreach (XElement attr in payload.Element("Attributes")?.Elements() ?? [])
        {
            expected.Add((attr.Name.LocalName, attr));
        }

        List<(string Name, TtlvItem Value)> actual = [];
        foreach (TtlvItem attr in actualPayload.FindAll(KmipTag.Attribute))
        {
            actual.Add((attr.Find(KmipTag.AttributeName)!.TextValue, attr.Find(KmipTag.AttributeValue)!));
        }

        foreach (TtlvItem attr in actualPayload.Find(KmipTag.Attributes)?.Children ?? [])
        {
            actual.Add((KmipTagNames.GetName(attr.Tag)?.Replace(" ", string.Empty, StringComparison.Ordinal) ?? string.Empty, attr));
        }

        foreach ((string name, XElement value) in expected.Where(e => ComparedAttributes.Contains(e.Name)))
        {
            string key = name.Replace(" ", string.Empty, StringComparison.Ordinal);
            TtlvItem converted = OasisXmlConverter.Instance.Convert(value).WithTag(KmipTag.AttributeValue);
            bool found = actual.Any(a => a.Name.Replace(" ", string.Empty, StringComparison.Ordinal) == key && a.Value.WithTag(KmipTag.AttributeValue).ContentEquals(converted));
            Assert.True(found, $"{where}: attribute {name} {converted} is missing or differs.");
        }
    }

    private static string Value(XElement? element) => element?.Attribute("value")?.Value ?? string.Empty;
}
