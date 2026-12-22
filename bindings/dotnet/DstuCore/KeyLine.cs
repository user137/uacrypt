using System.Security.Cryptography;
using System.Text;
using DstuCore.Native;

namespace DstuCore;

/// <summary>Keys as the lines of text <c>uacrypt</c> keeps in its key files, so that one key file serves
/// both (T-348). A kind is named as <c>uacrypt key-import --kind</c> takes it: <c>symmetric</c> (a
/// <see cref="SecretstreamKey"/>), or <c>sign163</c>, <c>sign257</c>, <c>sign431</c>, <c>box256</c>,
/// <c>box384</c>, <c>box512</c> followed by <c>-secret</c> or <c>-public</c>.</summary>
public static class KeyLine
{
    private const int MaxBytes = 256; // DSTU_KEY_LINE_MAX_BYTES

    /// <summary>The line for <paramref name="key"/>, final newline included. Only the key's length is
    /// checked. A line of a secret kind is as secret as the key. Throws <see cref="ArgumentException"/>
    /// for an unknown kind or a key of another length.</summary>
    public static byte[] Encode(string kind, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var kindBytes = KindBytes(kind);
        var buffer = new byte[MaxBytes];
        try
        {
            var status = NativeMethods.dstu_key_line_encode(
                kindBytes, key, (nuint)key.Length, buffer, MaxBytes, out var length);
            if (status == DstuStatus.ErrInvalidLength)
            {
                throw new ArgumentException($"a {kind} key has another length than {key.Length} bytes", nameof(key));
            }

            NativeStatus.ThrowIfError(status);
            return buffer[..(int)length];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The raw key in <paramref name="line"/>, which must hold a key of
    /// <paramref name="expectedKind"/>. Throws <see cref="DstuException"/> for a damaged line or a line of
    /// another kind, <see cref="ArgumentException"/> for an unknown kind.</summary>
    public static byte[] Decode(string expectedKind, byte[] line)
    {
        ArgumentNullException.ThrowIfNull(line);
        var kindBytes = KindBytes(expectedKind);
        var buffer = new byte[MaxBytes];
        try
        {
            NativeStatus.ThrowIfError(NativeMethods.dstu_key_line_decode(
                kindBytes, line, (nuint)line.Length, buffer, MaxBytes, out var length));
            return buffer[..(int)length];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    // The C side stops at the first NUL, which would accept "symmetric\0...".
    private static byte[] KindBytes(string kind)
    {
        ArgumentNullException.ThrowIfNull(kind);
        if (kind.Contains('\0'))
        {
            throw new ArgumentException("unknown key kind", nameof(kind));
        }

        return Encoding.UTF8.GetBytes(kind + "\0");
    }
}
