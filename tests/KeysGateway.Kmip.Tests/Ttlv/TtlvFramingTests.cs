using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Tests.Ttlv;

public sealed class TtlvFramingTests
{
    private static byte[] Message => TtlvWriter.Encode(TtlvItem.Structure(
        KmipTag.RequestMessage,
        TtlvItem.Structure(KmipTag.RequestHeader, TtlvItem.Integer(KmipTag.BatchCount, 1))));

    [Fact]
    public void Message_length_comes_from_the_header()
    {
        byte[] message = Message;
        Assert.Equal(message.Length, TtlvFraming.GetMessageLength(message.AsSpan(0, 8), 1024));
    }

    [Fact]
    public void Oversized_message_is_rejected_from_the_header_alone()
    {
        byte[] header = Convert.FromHexString("42007801" + "7FFFFFF8");
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvFraming.GetMessageLength(header, 1024 * 1024));
        Assert.Equal(TtlvErrorCode.MessageTooLarge, ex.ErrorCode);
    }

    [Fact]
    public void Non_structure_message_is_rejected()
    {
        byte[] header = Convert.FromHexString("42007802" + "00000004");
        TtlvFormatException ex = Assert.Throws<TtlvFormatException>(() => TtlvFraming.GetMessageLength(header, 1024));
        Assert.Equal(TtlvErrorCode.NotAStructure, ex.ErrorCode);
    }

    [Fact]
    public async Task Reads_consecutive_messages_from_a_stream()
    {
        byte[] message = Message;
        using MemoryStream stream = new([.. message, .. message]);
        byte[]? first = await TtlvFraming.ReadMessageAsync(stream, 1024, TestContext.Current.CancellationToken);
        byte[]? second = await TtlvFraming.ReadMessageAsync(stream, 1024, TestContext.Current.CancellationToken);
        byte[]? end = await TtlvFraming.ReadMessageAsync(stream, 1024, TestContext.Current.CancellationToken);
        Assert.Equal(message, first);
        Assert.Equal(message, second);
        Assert.Null(end);
    }

    [Fact]
    public async Task Stream_ending_mid_message_is_an_error()
    {
        byte[] message = Message;
        using MemoryStream stream = new(message[..^4]);
        TtlvFormatException ex = await Assert.ThrowsAsync<TtlvFormatException>(
            async () => await TtlvFraming.ReadMessageAsync(stream, 1024, TestContext.Current.CancellationToken));
        Assert.Equal(TtlvErrorCode.Truncated, ex.ErrorCode);
    }

    [Fact]
    public async Task Stream_ending_mid_header_is_an_error()
    {
        using MemoryStream stream = new(Message[..5]);
        await Assert.ThrowsAsync<TtlvFormatException>(
            async () => await TtlvFraming.ReadMessageAsync(stream, 1024, TestContext.Current.CancellationToken));
    }
}
