using System.Runtime.InteropServices;
using DstuCore.Native;

namespace DstuCore;

/// <summary>
/// dstu-core's stream-file codec, encrypting side (T-284, D-208): the framing behind
/// <see cref="SecretStreamEncryptStream"/>, for a caller that does its own I/O. Write
/// <see cref="Prefix"/> first, then one <see cref="SealChunk"/> record per full
/// <see cref="DstuConstants.SecretstreamChunkBytes"/>-byte chunk, then exactly one
/// <see cref="SealFinal"/> record. Public since T-335, as in every other binding.
/// </summary>
public sealed class SecretStreamFileEncryptor : IDisposable
{
    private readonly FileEncryptorHandle _handle;
    private readonly byte[] _prefix;

    /// <summary>Starts a stream file under <paramref name="key"/>.</summary>
    public SecretStreamFileEncryptor(SecretstreamKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _prefix = new byte[DstuConstants.SecretstreamFilePrefixBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_file_encryptor_new(key.Handle, _prefix, out _handle));
    }

    private SecretStreamFileEncryptor(FileEncryptorHandle handle, byte[] prefix)
    {
        _handle = handle;
        _prefix = prefix;
    }

    /// <summary>A stream file sealed to <paramref name="recipient"/> (format v3, T-265/T-269).</summary>
    public static SecretStreamFileEncryptor BoxSeal(BoxPublicKey recipient)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        var prefix = new byte[DstuConstants.BoxSealStreamPrefixBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_box_seal_stream(recipient.Handle, prefix, out var enc));
        return new SecretStreamFileEncryptor(enc, prefix);
    }

    /// <summary><c>crypto_box384</c> counterpart of <see cref="BoxSeal"/>.</summary>
    public static SecretStreamFileEncryptor Box384Seal(Box384PublicKey recipient)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        var prefix = new byte[DstuConstants.Box384SealStreamPrefixBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_box384_seal_stream(recipient.Handle, prefix, out var enc));
        return new SecretStreamFileEncryptor(enc, prefix);
    }

    /// <summary><c>crypto_box512</c> counterpart of <see cref="BoxSeal"/>.</summary>
    public static SecretStreamFileEncryptor Box512Seal(Box512PublicKey recipient)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        var prefix = new byte[DstuConstants.Box512SealStreamPrefixBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_box512_seal_stream(recipient.Handle, prefix, out var enc));
        return new SecretStreamFileEncryptor(enc, prefix);
    }

    /// <summary>A passphrase file (D-219/D-240). Runs Argon2id (256 MiB, t=3, about a second) on
    /// the calling thread. An empty passphrase is refused with <see cref="ArgumentException"/>.</summary>
    public static SecretStreamFileEncryptor PassphraseSeal(byte[] passphrase)
    {
        CheckPassphrase(passphrase);
        var prefix = new byte[DstuConstants.PassphraseFileSealStreamPrefixBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_passphrase_file_seal_stream(
            passphrase, (nuint)passphrase.Length, prefix, out var enc));
        return new SecretStreamFileEncryptor(enc, prefix);
    }

    internal static void CheckPassphrase(byte[] passphrase)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        if (passphrase.Length == 0)
        {
            throw new ArgumentException("the passphrase is empty", nameof(passphrase));
        }
    }

    /// <summary>The bytes to write before the first record.</summary>
    public byte[] Prefix => (byte[])_prefix.Clone();

    /// <summary>Seals one full <see cref="DstuConstants.SecretstreamChunkBytes"/>-byte chunk as a
    /// non-final record.</summary>
    public byte[] SealChunk(ReadOnlySpan<byte> chunk)
    {
        var record = new byte[DstuConstants.SecretstreamMaxRecordBytes];
        SealChunkInto(chunk, record);
        return record;
    }

    /// <summary>Seals <paramref name="chunk"/> into <paramref name="record"/>, which holds
    /// <see cref="DstuConstants.SecretstreamMaxRecordBytes"/> bytes, all of them written.</summary>
    internal void SealChunkInto(ReadOnlySpan<byte> chunk, byte[] record)
    {
        if (chunk.Length != DstuConstants.SecretstreamChunkBytes)
        {
            throw new ArgumentException(
                $"chunk must be exactly {DstuConstants.SecretstreamChunkBytes} bytes", nameof(chunk));
        }

        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_file_encryptor_seal_chunk(
            _handle, chunk, (nuint)chunk.Length, record, (nuint)record.Length));
    }

    /// <summary>Seals <paramref name="last"/> (at most
    /// <see cref="DstuConstants.SecretstreamChunkBytes"/> bytes) as the <c>Final</c> record.</summary>
    public byte[] SealFinal(ReadOnlySpan<byte> last)
    {
        var record = new byte[DstuConstants.SecretstreamMaxRecordBytes];
        return record.AsSpan(0, SealFinalInto(last, record)).ToArray();
    }

    /// <summary>Seals <paramref name="last"/> into <paramref name="record"/>; returns the record's
    /// length.</summary>
    internal int SealFinalInto(ReadOnlySpan<byte> last, byte[] record)
    {
        if (last.Length > DstuConstants.SecretstreamChunkBytes)
        {
            throw new ArgumentException(
                $"the last chunk must be at most {DstuConstants.SecretstreamChunkBytes} bytes", nameof(last));
        }

        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_file_encryptor_seal_final(
            _handle, last, (nuint)last.Length, record, (nuint)record.Length, out var recordLen));
        return (int)recordLen;
    }

    public void Dispose() => _handle.Dispose();
}

/// <summary>
/// dstu-core's stream-file codec, decrypting side (T-284, D-208): the checks behind
/// <see cref="SecretStreamDecryptStream"/>, for a caller that does its own I/O. Repeatedly read
/// exactly <see cref="NextLen"/> bytes and <see cref="Feed"/> them; at end of input call
/// <see cref="Finish"/>, which returns the <c>Final</c> chunk's plaintext or throws
/// <see cref="DstuException"/> if the stream is truncated. Public since T-335, as in every other
/// binding.
/// </summary>
public sealed class SecretStreamFileDecryptor : IDisposable
{
    private readonly FileDecryptorHandle _handle;

    /// <summary>Opens a stream file under <paramref name="key"/>; feed it from its first byte.</summary>
    public SecretStreamFileDecryptor(SecretstreamKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _handle = NativeMethods.dstu_secretstream_file_decryptor_new(key.Handle);
    }

    private SecretStreamFileDecryptor(FileDecryptorHandle handle)
    {
        _handle = handle;
    }

    /// <summary>Opens a <c>crypto_box</c> stream: <paramref name="prefix"/> is its first
    /// <see cref="DstuConstants.BoxOpenStreamPrefixBytes"/> bytes; feed the rest.</summary>
    public static SecretStreamFileDecryptor BoxOpen(BoxSecretKey secret, byte[] prefix)
    {
        ArgumentNullException.ThrowIfNull(secret);
        CheckLength(prefix, DstuConstants.BoxOpenStreamPrefixBytes, nameof(prefix));
        NativeStatus.ThrowIfError(NativeMethods.dstu_box_open_stream(secret.Handle, prefix, out var dec));
        return new SecretStreamFileDecryptor(dec);
    }

    /// <summary><c>crypto_box384</c> counterpart of <see cref="BoxOpen"/>.</summary>
    public static SecretStreamFileDecryptor Box384Open(Box384SecretKey secret, byte[] prefix)
    {
        ArgumentNullException.ThrowIfNull(secret);
        CheckLength(prefix, DstuConstants.Box384OpenStreamPrefixBytes, nameof(prefix));
        NativeStatus.ThrowIfError(NativeMethods.dstu_box384_open_stream(secret.Handle, prefix, out var dec));
        return new SecretStreamFileDecryptor(dec);
    }

    /// <summary><c>crypto_box512</c> counterpart of <see cref="BoxOpen"/>.</summary>
    public static SecretStreamFileDecryptor Box512Open(Box512SecretKey secret, byte[] prefix)
    {
        ArgumentNullException.ThrowIfNull(secret);
        CheckLength(prefix, DstuConstants.Box512OpenStreamPrefixBytes, nameof(prefix));
        NativeStatus.ThrowIfError(NativeMethods.dstu_box512_open_stream(secret.Handle, prefix, out var dec));
        return new SecretStreamFileDecryptor(dec);
    }

    /// <summary>Opens a passphrase file: <paramref name="header"/> is its first
    /// <see cref="DstuConstants.PassphraseFileHeaderBytes"/> bytes, checked before Argon2 runs;
    /// feed the rest.</summary>
    public static SecretStreamFileDecryptor PassphraseOpen(byte[] header, byte[] passphrase)
    {
        CheckLength(header, DstuConstants.PassphraseFileHeaderBytes, nameof(header));
        SecretStreamFileEncryptor.CheckPassphrase(passphrase);
        NativeStatus.ThrowIfError(NativeMethods.dstu_passphrase_file_open_stream(
            header, passphrase, (nuint)passphrase.Length, out var dec));
        return new SecretStreamFileDecryptor(dec);
    }

    private static void CheckLength(byte[] bytes, int length, string name)
    {
        ArgumentNullException.ThrowIfNull(bytes, name);
        if (bytes.Length != length)
        {
            throw new ArgumentException($"{name} must be exactly {length} bytes", name);
        }
    }

    /// <summary>How many bytes the next <see cref="Feed"/> takes.</summary>
    public int NextLen => (int)NativeMethods.dstu_secretstream_file_decryptor_next_len(_handle);

    /// <summary>Consumes exactly <see cref="NextLen"/> bytes; returns the plaintext of a verified
    /// non-final record, else an empty array.</summary>
    public byte[] Feed(byte[] data)
    {
        var plaintext = new byte[DstuConstants.SecretstreamChunkBytes];
        return plaintext.AsSpan(0, FeedInto(data, plaintext)).ToArray();
    }

    /// <summary>As <see cref="Feed"/>, into <paramref name="plaintext"/> (a chunk's size); returns
    /// how many bytes it released.</summary>
    internal int FeedInto(byte[] data, byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(data);
        var status = NativeMethods.dstu_secretstream_file_decryptor_feed(
            _handle, data, (nuint)data.Length, plaintext, (nuint)plaintext.Length, out var len);
        if (status == DstuStatus.ErrInvalidLength)
        {
            // plaintext is always a chunk's size here, so only data can be the wrong length.
            throw new ArgumentException($"data must be exactly NextLen ({NextLen}) bytes, got {data.Length}", nameof(data));
        }

        ThrowIfError(status);
        return (int)len;
    }

    /// <summary>End of input: the <c>Final</c> chunk's plaintext, or <see cref="DstuException"/>
    /// if the stream is truncated.</summary>
    public byte[] Finish()
    {
        var plaintext = new byte[DstuConstants.SecretstreamChunkBytes];
        return plaintext.AsSpan(0, FinishInto(plaintext)).ToArray();
    }

    /// <summary>As <see cref="Finish"/>, into <paramref name="plaintext"/>; returns the length.</summary>
    internal int FinishInto(byte[] plaintext)
    {
        var status = NativeMethods.dstu_secretstream_file_decryptor_finish(
            _handle, plaintext, (nuint)plaintext.Length, out var len);
        ThrowIfError(status);
        return (int)len;
    }

    /// <summary>Reports the codec's own message for a format or authentication error.</summary>
    private void ThrowIfError(DstuStatus status)
    {
        if (status == DstuStatus.Ok)
        {
            return;
        }

        // The codec keeps its first error's message, so a later call on the finished codec must
        // be reported by its own status, not that message (T-335's state category).
        if (status == DstuStatus.ErrFinalized)
        {
            NativeStatus.ThrowIfError(status);
        }

        var message = NativeMethods.dstu_secretstream_file_decryptor_last_error(_handle);
        if (message != IntPtr.Zero)
        {
            throw new DstuException(Marshal.PtrToStringUTF8(message)!);
        }

        NativeStatus.ThrowIfError(status);
    }

    public void Dispose() => _handle.Dispose();
}
