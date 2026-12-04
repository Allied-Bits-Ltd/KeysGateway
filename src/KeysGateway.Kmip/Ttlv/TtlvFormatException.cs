using System.Globalization;

using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// Thrown when a TTLV encoding is malformed or exceeds configured limits.
/// </summary>
/// <remarks>
/// The message never contains decoded values, because TTLV messages may carry key material or credentials.
/// </remarks>
public sealed class TtlvFormatException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TtlvFormatException"/> class.
    /// </summary>
    /// <param name="errorCode">The reason the encoding was rejected.</param>
    /// <param name="offset">The byte offset at which the problem was detected.</param>
    public TtlvFormatException(TtlvErrorCode errorCode, long offset)
        : base(KmipMessages.TtlvInvalidEncoding.Filled(errorCode.ToString(), offset.ToString(CultureInfo.InvariantCulture)))
    {
        ErrorCode = errorCode;
        Offset = offset;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TtlvFormatException"/> class.
    /// </summary>
    public TtlvFormatException()
        : this(TtlvErrorCode.InvalidLength, 0)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TtlvFormatException"/> class.
    /// </summary>
    /// <param name="message">The error message. It must not contain decoded values.</param>
    public TtlvFormatException(string message)
        : base(message)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TtlvFormatException"/> class.
    /// </summary>
    /// <param name="message">The error message. It must not contain decoded values.</param>
    /// <param name="innerException">The underlying exception.</param>
    public TtlvFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>
    /// Gets the reason the encoding was rejected.
    /// </summary>
    public TtlvErrorCode ErrorCode { get; }

    /// <summary>
    /// Gets the byte offset at which the problem was detected.
    /// </summary>
    public long Offset { get; }

    /// <summary>
    /// Gets the tag of the innermost item being decoded when the problem was detected, or <see langword="null"/> if its
    /// header could not be read.
    /// </summary>
    public KmipTag? Tag { get; internal set; }
}
