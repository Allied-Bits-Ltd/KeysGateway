using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

namespace KeysGateway.Server;

/// <summary>
/// The owner of an open file and the account the process runs as, on Linux (<c>statx</c> and <c>geteuid</c> of the C
/// library). .NET has no API for the owner of a file. Elsewhere, or with a C library that lacks <c>statx</c> (glibc before
/// 2.28), the owner is unknown and nothing is checked.
/// </summary>
internal static class UnixFileOwner
{
    private const int AtEmptyPath = 0x1000; // AT_EMPTY_PATH: the file descriptor itself
    private const uint StatxUid = 0x0008; // STATX_UID
    private const int StatxSize = 256; // sizeof(struct statx)
    private const int StatxUidOffset = 20; // stx_mask, stx_blksize (u32), stx_attributes (u64), stx_nlink (u32), then stx_uid (u32)

    private static readonly Lazy<Functions?> Libc = new(Load);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int StatxFunction(int dirfd, byte[] pathname, int flags, uint mask, [In, Out] byte[] statxbuf);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint GetEuidFunction();

    /// <summary>Gets the user ID of the owner of an open file.</summary>
    /// <param name="handle">The open file.</param>
    /// <returns>The owner's user ID, or <see langword="null"/> when it cannot be told (not Linux, no <c>statx</c>).</returns>
    public static uint? Of(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (!OperatingSystem.IsLinux() || Libc.Value is not { } libc)
        {
            return null;
        }

        byte[] buffer = new byte[StatxSize];
        bool added = false;
        try
        {
            handle.DangerousAddRef(ref added);
#pragma warning disable S3869 // statx needs the descriptor; the reference taken above keeps it open until the call returns.
            int fd = (int)handle.DangerousGetHandle();
#pragma warning restore S3869
            if (libc.Statx(fd, [0], AtEmptyPath, StatxUid, buffer) != 0 || (BitConverter.ToUInt32(buffer, 0) & StatxUid) == 0)
            {
                return null;
            }

            return BitConverter.ToUInt32(buffer, StatxUidOffset);
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }
    }

    /// <summary>Gets the effective user ID of the process.</summary>
    /// <returns>The user ID, or <see langword="null"/> when it cannot be told (not Linux).</returns>
    public static uint? CurrentUser() => OperatingSystem.IsLinux() && Libc.Value is { } libc ? libc.GetEuid() : null;

    /// <summary>
    /// Whether a file's owner is neither the account the process runs as nor root: that user can replace the file's
    /// content (a pepper or a private key) whatever its mode.
    /// </summary>
    /// <param name="owner">The file's owner, or <see langword="null"/> if unknown.</param>
    /// <param name="current">The process's user, or <see langword="null"/> if unknown.</param>
    /// <returns><see langword="true"/> when both are known and the owner is another user than these two.</returns>
    public static bool IsForeign(uint? owner, uint? current) => owner is { } o && current is { } c && o != c && o != 0;

    private static Functions? Load()
    {
        // "libc.so.6" is glibc's library name; "libc" lets the runtime probe for others.
        foreach (string name in new[] { "libc.so.6", "libc" })
        {
            if (NativeLibrary.TryLoad(name, out nint library)
                && NativeLibrary.TryGetExport(library, "statx", out nint statx)
                && NativeLibrary.TryGetExport(library, "geteuid", out nint geteuid))
            {
                return new Functions(
                    Marshal.GetDelegateForFunctionPointer<StatxFunction>(statx),
                    Marshal.GetDelegateForFunctionPointer<GetEuidFunction>(geteuid));
            }
        }

        return null;
    }

    private sealed record Functions(StatxFunction Statx, GetEuidFunction GetEuid);
}
