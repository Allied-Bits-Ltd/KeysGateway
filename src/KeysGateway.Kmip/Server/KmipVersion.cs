using System.Globalization;

using KeysGateway.Core;
using KeysGateway.Core.Security;
using KeysGateway.Kmip.Protocol;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// A KMIP protocol version.
/// </summary>
/// <param name="Major">The major version.</param>
/// <param name="Minor">The minor version.</param>
public readonly record struct KmipVersion(int Major, int Minor) : IComparable<KmipVersion>
{
    /// <summary>Gets KMIP 1.4.</summary>
    public static KmipVersion V14 => new(1, 4);

    /// <summary>Gets KMIP 2.0.</summary>
    public static KmipVersion V20 => new(2, 0);

    /// <summary>Gets a value indicating whether this version uses the KMIP 2.x message model (Attributes instead of Template-Attribute).</summary>
    public bool IsV2 => Major >= 2;

    /// <inheritdoc/>
    public int CompareTo(KmipVersion other) => Major != other.Major ? Major.CompareTo(other.Major) : Minor.CompareTo(other.Minor);

    /// <summary>Compares two versions.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>The result.</returns>
    public static bool operator <(KmipVersion left, KmipVersion right) => left.CompareTo(right) < 0;

    /// <summary>Compares two versions.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>The result.</returns>
    public static bool operator >(KmipVersion left, KmipVersion right) => left.CompareTo(right) > 0;

    /// <summary>Compares two versions.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>The result.</returns>
    public static bool operator <=(KmipVersion left, KmipVersion right) => left.CompareTo(right) <= 0;

    /// <summary>Compares two versions.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>The result.</returns>
    public static bool operator >=(KmipVersion left, KmipVersion right) => left.CompareTo(right) >= 0;

    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}");
}
