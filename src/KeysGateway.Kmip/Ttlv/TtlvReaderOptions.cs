namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Limits and strictness settings for <see cref="TtlvReader"/>.
/// </summary>
/// <remarks>
/// The defaults are strict: they follow the encoding rules of KMIP 1.4 section 9.1 and KMIP 2.x section 10 exactly,
/// and bound memory and recursion for untrusted input.
/// </remarks>
public sealed record TtlvReaderOptions
{
    /// <summary>The largest accepted <see cref="MaxDepth"/>; deeper recursion could exhaust the stack.</summary>
    public const int MaxSupportedDepth = 256;

    /// <summary>The largest accepted <see cref="MaxMessageSize"/>: 64 MiB.</summary>
    public const int MaxSupportedMessageSize = 64 * 1024 * 1024;

    private readonly int maxMessageSize = 1024 * 1024;
    private readonly int maxDepth = 32;
    private readonly int maxItems = 16384;

    /// <summary>Gets the default options.</summary>
    public static TtlvReaderOptions Default { get; } = new();

    /// <summary>Gets the maximum message size in bytes, including the 8-byte header. The default is 1 MiB.</summary>
    public int MaxMessageSize
    {
        get => maxMessageSize;
        init => maxMessageSize = InRange(value, 8, MaxSupportedMessageSize);
    }

    /// <summary>Gets the maximum structure nesting depth. The top-level structure has depth 1. The default is 32.</summary>
    public int MaxDepth
    {
        get => maxDepth;
        init => maxDepth = InRange(value, 1, MaxSupportedDepth);
    }

    /// <summary>Gets the maximum number of items in one message. The default is 16384.</summary>
    public int MaxItems
    {
        get => maxItems;
        init => maxItems = InRange(value, 1, int.MaxValue);
    }

    /// <summary>
    /// Gets a value indicating whether padding bytes must be zero. The specification requires it; the default is <see langword="true"/>.
    /// </summary>
    public bool RequireZeroPadding { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether tags must start with 0x42 (specification) or 0x54 (extension), as the
    /// specification requires. The default is <see langword="true"/>.
    /// </summary>
    public bool RequireValidTagPrefix { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether the Date-Time Extended type (KMIP 2.0 and later) is accepted. The default is <see langword="true"/>.
    /// </summary>
    public bool AllowDateTimeExtended { get; init; } = true;

    private static int InRange(int value, int min, int max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(value, min);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(value, max);
        return value;
    }
}
