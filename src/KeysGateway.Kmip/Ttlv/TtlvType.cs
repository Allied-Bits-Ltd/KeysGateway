// The member names and the byte-sized values are fixed by the KMIP specification.
#pragma warning disable CA1008, CA1028, CA1720

namespace KeysGateway.Kmip.Ttlv;

/// <summary>
/// TTLV item types (KMIP 1.4 section 9.1.1.2; KMIP 2.x section 10.1.2).
/// </summary>
public enum TtlvType : byte
{
    /// <summary>A structure: a sequence of encoded items.</summary>
    Structure = 0x01,

    /// <summary>A 32-bit signed integer.</summary>
    Integer = 0x02,

    /// <summary>A 64-bit signed integer.</summary>
    LongInteger = 0x03,

    /// <summary>A big-endian two's complement integer whose length is a multiple of 8 bytes.</summary>
    BigInteger = 0x04,

    /// <summary>A 32-bit unsigned enumeration value.</summary>
    Enumeration = 0x05,

    /// <summary>A Boolean encoded as a 64-bit value: 0 (false) or 1 (true).</summary>
    Boolean = 0x06,

    /// <summary>A UTF-8 text string.</summary>
    TextString = 0x07,

    /// <summary>An opaque byte string.</summary>
    ByteString = 0x08,

    /// <summary>A date-time: 64-bit signed POSIX time in seconds.</summary>
    DateTime = 0x09,

    /// <summary>An interval: 32-bit unsigned number of seconds.</summary>
    Interval = 0x0A,

    /// <summary>A date-time with microsecond precision: 64-bit signed POSIX time in microseconds (KMIP 2.0 and later).</summary>
    DateTimeExtended = 0x0B,
}
