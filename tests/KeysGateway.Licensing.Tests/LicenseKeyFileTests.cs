using System.Text;
using AlliedBits.LicenseKeyLib;

namespace KeysGateway.Licensing.Tests;

[Collection("CurrentDirectory")]
public sealed class LicenseKeyFileTests : IDisposable
{
    private const string KeyText = "AB12-CD34\r\nEF56-GH78\r\n";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kg-lic-" + Guid.NewGuid().ToString("N"));

    public LicenseKeyFileTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort clean-up of the temporary folder
        }
        catch (UnauthorizedAccessException)
        {
            // best-effort clean-up of the temporary folder
        }
    }

    private string WriteFile(byte[] bytes, string name = "license.key")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    [Fact]
    public void ResolvePath_defaults_to_license_key_in_the_content_root()
    {
        Assert.Equal(Path.Combine(_dir, "license.key"), LicenseKeyFile.ResolvePath(_dir, null));
        Assert.Equal(Path.Combine(_dir, "license.key"), LicenseKeyFile.ResolvePath(_dir, string.Empty));
        Assert.Equal(Path.Combine(_dir, "license.key"), LicenseKeyFile.ResolvePath(_dir, "   "));
    }

    [Fact]
    public void ResolvePath_resolves_a_relative_setting_against_the_content_root()
    {
        string original = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = Path.GetTempPath();
            Assert.Equal(Path.Combine(_dir, "keys", "my.key"), LicenseKeyFile.ResolvePath(_dir, Path.Combine("keys", "my.key")));
        }
        finally
        {
            Environment.CurrentDirectory = original;
        }
    }

    [Fact]
    public void ResolvePath_keeps_an_absolute_setting()
    {
        string absolute = Path.Combine(Path.GetTempPath(), "elsewhere", "x.key");
        Assert.Equal(absolute, LicenseKeyFile.ResolvePath(_dir, absolute));
    }

    [Fact]
    public void TryResolvePath_resolves_a_valid_setting_like_ResolvePath()
    {
        Assert.True(LicenseKeyFile.TryResolvePath(_dir, "my.key", out string? path, out string? errorType));
        Assert.Equal(Path.Combine(_dir, "my.key"), path);
        Assert.Null(errorType);
    }

    [Fact]
    public void TryResolvePath_reports_an_invalid_setting_by_exception_type()
    {
        Assert.False(LicenseKeyFile.TryResolvePath(_dir, "bad\0name.key", out string? path, out string? errorType));
        Assert.Null(path);
        Assert.Equal(nameof(ArgumentException), errorType);
    }

    [Fact]
    public void ReadConfigured_reads_the_resolved_file()
    {
        string path = WriteFile(Encoding.UTF8.GetBytes(KeyText), "configured.key");

        LicenseKeyFileContent result = LicenseKeyFile.ReadConfigured(_dir, "configured.key");

        Assert.Equal(LicenseFileStatus.Read, result.Status);
        Assert.Equal(path, result.Source);
        Assert.Equal(KeyText, result.Text);
    }

    [Fact]
    public void ReadConfigured_with_an_invalid_path_is_unreadable_and_never_throws()
    {
        LicenseKeyFileContent result = LicenseKeyFile.ReadConfigured(_dir, "bad\0name\nnext.key");

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.Equal(nameof(ArgumentException), result.ErrorType);
        Assert.Equal("bad?name?next.key", result.Source); // control characters are not put into the log
        Assert.Null(result.Text);
    }

    [Fact]
    public void Read_an_invalid_path_is_unreadable()
    {
        LicenseKeyFileContent result = LicenseKeyFile.Read(Path.Combine(_dir, "bad\0name.key"));

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.Equal(nameof(ArgumentException), result.ErrorType);
    }

    [Fact]
    public void Read_missing_file()
    {
        string path = Path.Combine(_dir, "nothing.key");

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.Missing, result.Status);
        Assert.Equal(path, result.Source);
        Assert.Null(result.Text);
        Assert.Null(result.ErrorType);
    }

    [Fact]
    public void Read_missing_folder_is_missing()
    {
        Assert.Equal(LicenseFileStatus.Missing, LicenseKeyFile.Read(Path.Combine(_dir, "no", "such", "license.key")).Status);
    }

    [Fact]
    public void Read_directory()
    {
        LicenseKeyFileContent result = LicenseKeyFile.Read(_dir);

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.NotNull(result.ErrorType);
        Assert.Null(result.Text);
    }

    [Fact]
    public void Read_locked_file()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Mandatory file locks exist on Windows only.");
        string path = WriteFile(Encoding.UTF8.GetBytes(KeyText));
        using var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.Equal("IOException", result.ErrorType);
    }

    [Fact]
    public void Read_file_without_read_permission()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "File modes are checked on Linux only.");
        Assert.SkipWhen(Environment.UserName == "root" || Environment.GetEnvironmentVariable("USER") == "root", "root ignores file modes.");
        string path = WriteFile(Encoding.UTF8.GetBytes(KeyText));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.None);
        }

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.Equal("UnauthorizedAccessException", result.ErrorType);
    }

    [Fact]
    public void Read_whitespace_only()
    {
        LicenseKeyFileContent result = LicenseKeyFile.Read(WriteFile(Encoding.UTF8.GetBytes(" \r\n\t \n")));

        Assert.Equal(LicenseFileStatus.Empty, result.Status);
        Assert.Null(result.Text);
    }

    [Fact]
    public void Read_zero_bytes()
    {
        LicenseKeyFileContent result = LicenseKeyFile.Read(WriteFile([]));

        Assert.Equal(LicenseFileStatus.Empty, result.Status);
        Assert.Equal(0, result.Length);
    }

    [Fact]
    public void Read_a_bom_only_file_is_empty()
    {
        Assert.Equal(LicenseFileStatus.Empty, LicenseKeyFile.Read(WriteFile([0xEF, 0xBB, 0xBF])).Status);
    }

    [Fact]
    public void Read_more_than_MaxTextLength_characters()
    {
        string path = WriteFile(Encoding.ASCII.GetBytes(new string('A', LicenseKeyText.MaxTextLength + 1)));

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.TooLarge, result.Status);
        Assert.Null(result.Text);
        Assert.Equal(LicenseKeyText.MaxTextLength + 1, result.Length);
    }

    [Fact]
    public void Read_exactly_MaxTextLength_characters()
    {
        string path = WriteFile(Encoding.ASCII.GetBytes(new string('A', LicenseKeyText.MaxTextLength)));

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.Read, result.Status);
        Assert.Equal(LicenseKeyText.MaxTextLength, result.Text!.Length);
    }

    [Fact]
    public void Read_a_huge_file_without_decoding_it()
    {
        string path = Path.Combine(_dir, "huge.key");
        using (var fs = new FileStream(path, FileMode.Create))
        {
            fs.SetLength((4L * LicenseKeyText.MaxTextLength) + 5);
        }

        LicenseKeyFileContent result = LicenseKeyFile.Read(path);

        Assert.Equal(LicenseFileStatus.TooLarge, result.Status);
        Assert.Equal((4L * LicenseKeyText.MaxTextLength) + 5, result.Length);
    }

    [Fact]
    public void Read_a_huge_non_seekable_stream_without_reading_all_of_it()
    {
        using var stream = new NonSeekableStream((4L * LicenseKeyText.MaxTextLength) + 1000);

        LicenseKeyFileContent result = LicenseKeyFile.Read(stream, "-");

        Assert.Equal(LicenseFileStatus.TooLarge, result.Status);
        Assert.Equal("-", result.Source);
        Assert.True(stream.Consumed <= (4L * LicenseKeyText.MaxTextLength) + 4 + 1, "Too much was read from the stream.");
    }

    public static TheoryData<string> Encodings() => new() { "utf8", "utf8-bom", "utf16le", "utf16be" };

    [Theory]
    [MemberData(nameof(Encodings))]
    public void Read_decodes_by_byte_order_mark_and_keeps_the_text(string kind)
    {
        byte[] bytes = kind switch
        {
            "utf8" => new UTF8Encoding(false).GetBytes(KeyText),
            "utf8-bom" => [.. Encoding.UTF8.GetPreamble(), .. new UTF8Encoding(false).GetBytes(KeyText)],
            "utf16le" => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(KeyText)],
            _ => [.. Encoding.BigEndianUnicode.GetPreamble(), .. Encoding.BigEndianUnicode.GetBytes(KeyText)],
        };

        LicenseKeyFileContent result = LicenseKeyFile.Read(WriteFile(bytes));

        Assert.Equal(LicenseFileStatus.Read, result.Status);
        Assert.Equal(KeyText, result.Text);
        Assert.DoesNotContain('\uFEFF', result.Text!);
        Assert.Equal(bytes.Length, result.Length);
        Assert.Null(result.ErrorType);
    }

    [Fact]
    public void Read_removes_only_one_leading_bom_character()
    {
        byte[] bytes = [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetPreamble(), .. new UTF8Encoding(false).GetBytes("KEY")];

        LicenseKeyFileContent result = LicenseKeyFile.Read(WriteFile(bytes));

        Assert.Equal("\uFEFFKEY", result.Text);
    }

    [Fact]
    public void Read_stream_returns_the_text()
    {
        using var stream = new NonSeekableStream(new UTF8Encoding(false).GetBytes(KeyText));

        LicenseKeyFileContent result = LicenseKeyFile.Read(stream, "-");

        Assert.Equal(LicenseFileStatus.Read, result.Status);
        Assert.Equal("-", result.Source);
        Assert.Equal(KeyText, result.Text);
        Assert.Equal(Encoding.UTF8.GetByteCount(KeyText), result.Length);
    }

    [Fact]
    public void Read_stream_empty_whitespace_and_too_large()
    {
        using var empty = new NonSeekableStream([]);
        using var blank = new NonSeekableStream(" \n "u8.ToArray());
        using var big = new NonSeekableStream(Encoding.ASCII.GetBytes(new string('A', LicenseKeyText.MaxTextLength + 1)));

        Assert.Equal(LicenseFileStatus.Empty, LicenseKeyFile.Read(empty, "-").Status);
        Assert.Equal(LicenseFileStatus.Empty, LicenseKeyFile.Read(blank, "-").Status);
        Assert.Equal(LicenseFileStatus.TooLarge, LicenseKeyFile.Read(big, "-").Status);
    }

    [Fact]
    public void Read_stream_that_fails_is_unreadable_and_records_only_the_type()
    {
        using var stream = new ThrowingStream();

        LicenseKeyFileContent result = LicenseKeyFile.Read(stream, "-");

        Assert.Equal(LicenseFileStatus.Unreadable, result.Status);
        Assert.Equal("IOException", result.ErrorType);
        Assert.Null(result.Text);
    }

    private sealed class NonSeekableStream : Stream
    {
        private readonly byte[]? _data;
        private readonly long _size;
        private long _position;

        public NonSeekableStream(byte[] data)
        {
            _data = data;
            _size = data.Length;
        }

        public NonSeekableStream(long size) => _size = size;

        public long Consumed => _position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            int n = (int)Math.Min(buffer.Length, _size - _position);
            if (_data is null)
            {
                buffer[..n].Fill((byte)'A');
            }
            else
            {
                _data.AsSpan((int)_position, n).CopyTo(buffer);
            }

            _position += n;
            return n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ThrowingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("secret detail that must not be recorded");

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
