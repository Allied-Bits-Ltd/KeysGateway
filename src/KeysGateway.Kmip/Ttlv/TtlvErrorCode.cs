namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// The reason a TTLV encoding was rejected.
/// </summary>
public enum TtlvErrorCode
{
    /// <summary>The input ended before the item was complete.</summary>
    Truncated,

    /// <summary>Bytes remain after the top-level item.</summary>
    TrailingData,

    /// <summary>The message exceeds the configured maximum size.</summary>
    MessageTooLarge,

    /// <summary>Structures are nested deeper than the configured maximum.</summary>
    TooDeep,

    /// <summary>The message contains more items than the configured maximum.</summary>
    TooManyItems,

    /// <summary>The tag does not start with 0x42 (specification) or 0x54 (extension).</summary>
    InvalidTag,

    /// <summary>The item type is not defined.</summary>
    UnknownType,

    /// <summary>The length field is not valid for the item type.</summary>
    InvalidLength,

    /// <summary>Padding bytes are not zero.</summary>
    NonZeroPadding,

    /// <summary>A Boolean value is neither 0 nor 1.</summary>
    InvalidBoolean,

    /// <summary>A text string is not valid UTF-8.</summary>
    InvalidUtf8,

    /// <summary>The top-level item is not a structure.</summary>
    NotAStructure,
}
