using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Thrown by a typed accessor of <see cref="TtlvItem"/> when the item has another type. It derives from
/// <see cref="InvalidOperationException"/>, which the callers catch; the tag and types are kept for diagnostics.
/// </summary>
public sealed class TtlvWrongTypeException : InvalidOperationException
{
    /// <summary>Initializes a new instance of the <see cref="TtlvWrongTypeException"/> class.</summary>
    /// <param name="message">The message. It must not contain decoded values.</param>
    /// <param name="tag">The tag of the item.</param>
    /// <param name="actual">The type of the item.</param>
    /// <param name="expected">The type the accessor expected.</param>
    public TtlvWrongTypeException(string message, KmipTag tag, TtlvType actual, TtlvType expected)
        : base(message)
    {
        Tag = tag;
        Actual = actual;
        Expected = expected;
    }

    /// <summary>Initializes a new instance of the <see cref="TtlvWrongTypeException"/> class.</summary>
    public TtlvWrongTypeException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="TtlvWrongTypeException"/> class.</summary>
    /// <param name="message">The message. It must not contain decoded values.</param>
    public TtlvWrongTypeException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="TtlvWrongTypeException"/> class.</summary>
    /// <param name="message">The message. It must not contain decoded values.</param>
    /// <param name="innerException">The underlying exception.</param>
    public TtlvWrongTypeException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Gets the tag of the item.</summary>
    public KmipTag Tag { get; }

    /// <summary>Gets the type of the item.</summary>
    public TtlvType Actual { get; }

    /// <summary>Gets the type the accessor expected.</summary>
    public TtlvType Expected { get; }
}
