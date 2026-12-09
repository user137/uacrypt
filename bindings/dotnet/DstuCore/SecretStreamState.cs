using DstuCore.Native;

namespace DstuCore;

/// <summary>
/// Encrypting half of a <c>crypto_secretstream</c> session - a direct wrapper of the core's
/// <c>PushState</c>, public since T-335 as in every other binding. See
/// <see cref="SecretStreamEncryptStream"/> for the <see cref="Stream"/> built on the file format.
/// </summary>
public sealed class SecretStreamPushState : IDisposable
{
    private readonly PushStateHandle _handle;
    private readonly byte[] _header = new byte[DstuConstants.SecretstreamHeaderBytes];

    /// <summary>Starts a new stream under <paramref name="key"/> with a fresh random header.</summary>
    public SecretStreamPushState(SecretstreamKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_push_init(key.Handle, out _handle, _header));
    }

    /// <summary>This stream's header - must travel with the chunks; a
    /// <see cref="SecretStreamPullState"/> needs it to decrypt them.</summary>
    public byte[] Header => (byte[])_header.Clone();

    /// <summary>Whether a <see cref="SecretStreamTag.Final"/> chunk has been pushed.</summary>
    public bool IsFinalized => NativeMethods.dstu_secretstream_push_is_finalized(_handle);

    /// <summary>Encrypts <paramref name="plaintext"/> as one chunk. The caller transmits the
    /// ciphertext, the auth tag and <paramref name="tag"/> for <see cref="SecretStreamPullState.Pull"/>.
    /// Throws <see cref="InvalidOperationException"/> after a <see cref="SecretStreamTag.Final"/> chunk.</summary>
    public (byte[] Ciphertext, byte[] AuthTag) Push(SecretStreamTag tag, byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var ciphertext = new byte[plaintext.Length];
        var authTag = new byte[DstuConstants.SecretstreamTagBytes];
        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_push(
            _handle, tag, plaintext, (nuint)plaintext.Length, ciphertext, (nuint)ciphertext.Length, authTag));
        return (ciphertext, authTag);
    }

    public void Dispose() => _handle.Dispose();
}

/// <summary>
/// Decrypting half of a <c>crypto_secretstream</c> session - a direct wrapper of the core's
/// <c>PullState</c>, public since T-335 as in every other binding.
/// </summary>
public sealed class SecretStreamPullState : IDisposable
{
    private readonly PullStateHandle _handle;

    /// <summary>Resumes the stream <paramref name="header"/> (from
    /// <see cref="SecretStreamPushState.Header"/>) started under <paramref name="key"/>.</summary>
    public SecretStreamPullState(SecretstreamKey key, byte[] header)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(header);
        if (header.Length != DstuConstants.SecretstreamHeaderBytes)
        {
            throw new ArgumentException(
                $"header must be exactly {DstuConstants.SecretstreamHeaderBytes} bytes", nameof(header));
        }

        _handle = NativeMethods.dstu_secretstream_pull_init(key.Handle, header);
    }

    /// <summary>Whether a <see cref="SecretStreamTag.Final"/> chunk has been pulled.</summary>
    public bool IsFinalized => NativeMethods.dstu_secretstream_pull_is_finalized(_handle);

    /// <summary>Verifies and decrypts one chunk. Throws <see cref="DstuException"/> on a wrong
    /// key or a tampered chunk, <see cref="InvalidOperationException"/> after the
    /// <see cref="SecretStreamTag.Final"/> chunk.</summary>
    public (byte[] Plaintext, SecretStreamTag Tag) Pull(SecretStreamTag tag, byte[] ciphertext, byte[] authTag)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(authTag);
        if (authTag.Length != DstuConstants.SecretstreamTagBytes)
        {
            throw new ArgumentException(
                $"authTag must be exactly {DstuConstants.SecretstreamTagBytes} bytes", nameof(authTag));
        }

        var plaintext = new byte[ciphertext.Length];
        NativeStatus.ThrowIfError(NativeMethods.dstu_secretstream_pull(
            _handle, (byte)tag, ciphertext, (nuint)ciphertext.Length, authTag, plaintext,
            (nuint)plaintext.Length, out var tagOut));
        return (plaintext, tagOut);
    }

    public void Dispose() => _handle.Dispose();
}
