using KeysGateway.Core.Transit;

namespace KeysGateway.Core.Tests;

/// <summary>Standard Base64 read as Vault reads it: line breaks are skipped, padding is required, errors have an offset.</summary>
public sealed class TransitBase64Tests
{
    [Theory]
    [InlineData("", -1)]
    [InlineData("aGVsbG8=", -1)]
    [InlineData("aGVsbA==", -1)]
    [InlineData("aGVs\r\nbG8=", -1)]
    [InlineData("aGVsbG8=\n", -1)]
    [InlineData("aGVsbA=\n=", -1)]
    [InlineData("not base64!", 3)]
    [InlineData("%%%", 0)]
    [InlineData("ab%c", 2)]
    [InlineData("aGVsbG8", 4)]
    [InlineData("aGVs=G8=", 4)]
    [InlineData("aGVs bG8=", 4)]
    [InlineData("aGVs\tbG8=", 4)]
    [InlineData("aGVsbG8=x", 8)]
    [InlineData("aGVsbA=", 7)]
    [InlineData("aGVsbA=x", 6)]
    [InlineData("=", 0)]
    [InlineData("a=", 1)]
    [InlineData("a", 0)]
    [InlineData("aGVsbG8é", 7)]
    public void FindError_GivesVaultsOffset(string text, int offset)
    {
        Assert.Equal(offset, TransitBase64.FindError(text));
    }

    [Theory]
    [InlineData("aGVsbG8=", "hello")]
    [InlineData("aGVs\r\nbG8=", "hello")]
    [InlineData("aGVsbA=\r\n=", "hell")]
    [InlineData("", "")]
    public void TryDecode_SkipsLineBreaks(string text, string expected)
    {
        Assert.True(TransitBase64.TryDecode(text, out byte[] bytes));
        Assert.Equal(expected, System.Text.Encoding.ASCII.GetString(bytes));
    }

    [Theory]
    [InlineData("aGVs bG8=")]
    [InlineData("aGVsbG8")]
    public void TryDecode_RefusesWhatVaultRefuses(string text)
    {
        Assert.False(TransitBase64.TryDecode(text, out byte[] bytes));
        Assert.Empty(bytes);
    }
}
