using System.Security.Cryptography;
using DstuCore.Native;

namespace DstuCore;

/// <summary>DSTU 4145 <c>m=431</c> signing key (<c>crypto_sign431</c>, T-338) - about
/// 192-bit security; tools built for Diia's <c>m=257</c> signatures do not verify it. Same shape
/// as <see cref="SigningKey257"/>, a distinct type - not interchangeable with it. Signing is deterministic
/// (Kupyna-KMAC-derived nonce) - no RNG dependency beyond key generation.</summary>
public sealed class SigningKey431 : IDisposable
{
    private readonly SigningKey431Handle _handle;

    private SigningKey431(SigningKey431Handle handle)
    {
        _handle = handle;
    }

    /// <summary>Generates a fresh signing key from the OS CSPRNG.</summary>
    public static SigningKey431 Generate()
    {
        NativeStatus.ThrowIfError(NativeMethods.dstu_sign431_key_generate(out var handle));
        return new SigningKey431(handle);
    }

    /// <summary>Builds a signing key from a big-endian <see cref="DstuConstants.Sign431PrivateKeyBytes"/>-byte
    /// scalar. Throws <see cref="ArgumentException"/> if the scalar is zero or >= the curve order.</summary>
    public static SigningKey431 FromBytes(byte[] d)
    {
        ArgumentNullException.ThrowIfNull(d);
        if (d.Length != DstuConstants.Sign431PrivateKeyBytes)
        {
            throw new ArgumentException($"d must be exactly {DstuConstants.Sign431PrivateKeyBytes} bytes", nameof(d));
        }

        NativeStatus.ThrowIfError(NativeMethods.dstu_sign431_key_from_bytes(d, out var handle));
        return new SigningKey431(handle);
    }

    /// <summary>Copies out this key's big-endian <see cref="DstuConstants.Sign431PrivateKeyBytes"/>-byte
    /// scalar encoding. <b>The caller is responsible for wiping the returned array once done</b>
    /// (e.g. via <see cref="CryptographicOperations.ZeroMemory"/>) - this copies secret material
    /// into a managed buffer the wrapped Rust key's own zeroize-on-drop cannot reach.</summary>
    public byte[] ToBytes()
    {
        var outBytes = new byte[DstuConstants.Sign431PrivateKeyBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_sign431_key_bytes(_handle, outBytes));
        return outBytes;
    }

    /// <summary>Derives the public verifying key for this signing key.</summary>
    public VerifyingKey431 VerifyingKey() => new(NativeMethods.dstu_sign431_verifying_key(_handle));

    /// <summary>Signs <paramref name="message"/>, hashing it with Kupyna-384 internally.
    /// An empty message is refused with an argument error.</summary>
    public byte[] Sign(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Length == 0)
        {
            throw new ArgumentException("the message is empty: DSTU 4145 signs only a non-empty message", nameof(message));
        }

        var sig = new byte[DstuConstants.Sign431SignatureBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_sign431(_handle, message, (nuint)message.Length, sig));
        return sig;
    }

    /// <summary>Signs an already-computed <see cref="DstuConstants.Sign431DigestBytes"/>-byte
    /// Kupyna-384 digest directly - for a message hashed incrementally rather than held whole in
    /// memory.
    /// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest does not show it (D-287).</summary>
    public byte[] SignDigest(byte[] digest)
    {
        ArgumentNullException.ThrowIfNull(digest);
        if (digest.Length != DstuConstants.Sign431DigestBytes)
        {
            throw new ArgumentException($"digest must be exactly {DstuConstants.Sign431DigestBytes} bytes", nameof(digest));
        }

        var sig = new byte[DstuConstants.Sign431SignatureBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_sign431_digest(_handle, digest, sig));
        return sig;
    }

    public void Dispose() => _handle.Dispose();
}

/// <summary>DSTU 4145 <c>m=431</c> public verifying key. No curve-tag byte at this layer - the
/// tag/dispatch mechanism lives at the <c>uacrypt</c> serialization layer only (D-118), the same
/// convention the underlying C ABI's own module doc documents.</summary>
public sealed class VerifyingKey431 : IDisposable
{
    private readonly VerifyingKey431Handle _handle;

    internal VerifyingKey431(VerifyingKey431Handle handle)
    {
        _handle = handle;
    }

    /// <summary>Builds a verifying key from <see cref="DstuConstants.Sign431PublicKeyBytes"/> bytes
    /// of plain <c>x || y</c> encoding - no validation that the point is on the curve, matching the
    /// wrapped Rust function's own convention.</summary>
    public static VerifyingKey431 FromBytes(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length != DstuConstants.Sign431PublicKeyBytes)
        {
            throw new ArgumentException($"bytes must be exactly {DstuConstants.Sign431PublicKeyBytes} bytes", nameof(bytes));
        }

        return new VerifyingKey431(NativeMethods.dstu_verifying_key431_from_bytes(bytes));
    }

    /// <summary>Copies out this key's plain <c>x || y</c> <see cref="DstuConstants.Sign431PublicKeyBytes"/>-byte
    /// encoding (<b>not</b> the DSTU 4145 standard's own compressed point encoding).</summary>
    public byte[] ToBytes()
    {
        var outBytes = new byte[DstuConstants.Sign431PublicKeyBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_verifying_key431_to_bytes(_handle, outBytes));
        return outBytes;
    }

    /// <summary>Verifies <paramref name="sig"/> over <paramref name="message"/>.
    /// An empty message never verifies.</summary>
    public bool Verify(byte[] message, byte[] sig)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(sig);
        if (sig.Length != DstuConstants.Sign431SignatureBytes)
        {
            throw new ArgumentException($"sig must be exactly {DstuConstants.Sign431SignatureBytes} bytes", nameof(sig));
        }

        return NativeMethods.dstu_verify431(_handle, message, (nuint)message.Length, sig);
    }

    /// <summary>Verifies <paramref name="sig"/> over an already-computed
    /// <see cref="DstuConstants.Sign431DigestBytes"/>-byte digest directly.
    /// A digest does not show that the message was empty, which DSTU 4145 excludes: check that first (D-287).</summary>
    public bool VerifyDigest(byte[] digest, byte[] sig)
    {
        ArgumentNullException.ThrowIfNull(digest);
        ArgumentNullException.ThrowIfNull(sig);
        if (digest.Length != DstuConstants.Sign431DigestBytes)
        {
            throw new ArgumentException($"digest must be exactly {DstuConstants.Sign431DigestBytes} bytes", nameof(digest));
        }

        if (sig.Length != DstuConstants.Sign431SignatureBytes)
        {
            throw new ArgumentException($"sig must be exactly {DstuConstants.Sign431SignatureBytes} bytes", nameof(sig));
        }

        return NativeMethods.dstu_verify431_digest(_handle, digest, sig);
    }

    public void Dispose() => _handle.Dispose();
}
