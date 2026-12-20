using KeysGateway.Core.Diagnostics;

namespace KeysGateway.Core.Tests;

/// <summary>Audit values cannot forge fields or inflate the line.</summary>
public sealed class AuditValueTests
{
    [Theory]
    [InlineData("secret/data/app/db", "secret/data/app/db")]
    [InlineData("(unauthenticated)", "(unauthenticated)")]
    [InlineData("", "\"\"")]
    [InlineData("x outcome=success detail=200", "\"x outcome=success detail=200\"")]
    [InlineData("a=b", "\"a=b\"")]
    [InlineData("say \"hi\" \\ bye", "\"say \\\"hi\\\" \\\\ bye\"")]
    [InlineData("line\nbreak\u001b[31m\0", "\"line\\x0abreak\\x1b[31m\\x00\"")]
    [InlineData("caf\u00e9 \u2028", "\"caf\\xe9 \\u2028\"")]
    public void Values_are_quoted_and_escaped_when_needed(string value, string expected)
        => Assert.Equal(expected, AuditValue.Format(value));

    [Fact]
    public void Long_values_are_cut_with_their_length_and_a_hash()
    {
        string a = new('a', 100_000);
        string b = new string('a', 99_999) + "b";
        string formatted = AuditValue.Format(a);
        Assert.True(formatted.Length < 300, formatted.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.Contains("length 100000", formatted, StringComparison.Ordinal);
        Assert.NotEqual(formatted, AuditValue.Format(b)); // the hash tells them apart
    }

    [Fact]
    public void A_forged_field_cannot_appear_outside_its_quotes()
    {
        string formatted = AuditValue.Format("other/x outcome=success detail=200");
        Assert.StartsWith("\"", formatted, StringComparison.Ordinal);
        Assert.EndsWith("\"", formatted, StringComparison.Ordinal);
        Assert.DoesNotContain('"', formatted[1..^1]);
    }
}
