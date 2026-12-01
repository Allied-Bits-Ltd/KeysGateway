using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Ttlv;

public sealed class TtlvRobustnessTests
{
    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(long.MinValue)]
    public void Out_of_range_date_times_decode_but_are_reported_safely(long seconds)
    {
        TtlvItem item = TtlvReader.Read(TtlvWriter.Encode(TtlvItem.DateTime(KmipTag.ActivationDate, seconds)));
        Assert.Equal(seconds, item.DateTimeSeconds);
        Assert.False(item.TryGetDateTime(out _));
        Assert.Throws<InvalidOperationException>(() => item.DateTimeValue);
    }

    [Fact]
    public void In_range_date_time_is_returned()
    {
        TtlvItem item = TtlvItem.DateTime(KmipTag.ActivationDate, 1_700_000_000);
        Assert.True(item.TryGetDateTime(out DateTimeOffset value));
        Assert.Equal(1_700_000_000, value.ToUnixTimeSeconds());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(TtlvReaderOptions.MaxSupportedDepth + 1)]
    public void Unsafe_depth_limits_are_rejected(int depth)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TtlvReaderOptions { MaxDepth = depth });
    }

    [Theory]
    [InlineData(7)]
    [InlineData(TtlvReaderOptions.MaxSupportedMessageSize + 1)]
    public void Unsafe_size_limits_are_rejected(int size)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TtlvReaderOptions { MaxMessageSize = size });
    }
}
