namespace DstuCore.Native;

/// <summary>
/// Maps a raw <see cref="DstuStatus"/> to the public exception a caller should actually see
/// (cross-language style guide principle 4 - a typed result at the API boundary, not a raw native
/// code). <see cref="DstuException"/> covers a genuine crypto-operation/data-integrity failure
/// (wrong key, tampered/truncated/corrupted input, environment failure); <see cref="ArgumentException"/>
/// covers a caller-supplied value that is well-formed C# but invalid crypto input (a DSTU 4145
/// scalar out of range). The remaining statuses (<see cref="DstuStatus.ErrBufferTooSmall"/>,
/// <see cref="DstuStatus.ErrNullPointer"/>, <see cref="DstuStatus.ErrInvalidLength"/>,
/// <see cref="DstuStatus.ErrPanic"/>) can only happen if this wrapper itself computed a buffer
/// size or handle wrong - they surface as <see cref="InvalidOperationException"/> ("internal
/// error") rather than a public failure mode a caller is expected to handle, mirroring
/// <c>bindings/python</c>'s own <c>DstuError</c>/<c>ValueError</c> split.
/// </summary>
internal static class NativeStatus
{
    internal static void ThrowIfError(DstuStatus status)
    {
        switch (status)
        {
            case DstuStatus.Ok:
                return;
            case DstuStatus.ErrRandom:
                throw new DstuException("OS CSPRNG failure while generating random data");
            case DstuStatus.ErrTagMismatch:
                throw new DstuException("authentication failed: wrong key, or tampered ciphertext/tag/nonce/header");
            case DstuStatus.ErrTruncated:
                throw new DstuException("input is shorter than the minimum valid length for this construction");
            case DstuStatus.ErrUnknownTag:
                throw new DstuException("secretstream chunk has an invalid tag byte - the stream is corrupted or truncated");
            case DstuStatus.ErrFinalized:
                throw new InvalidOperationException("this secretstream state or stream-file codec is finished: it already emitted or consumed its Final chunk, or failed earlier");
            case DstuStatus.ErrSelftestFailed:
                throw new DstuException("dstu_selftest: a known-answer self-check failed against the compiled build");
            case DstuStatus.ErrHashError:
                throw new DstuException("crypto_pwhash: internal Argon2/PHC-encoding failure");
            case DstuStatus.ErrInvalidKey:
                throw new ArgumentException("invalid key material (e.g. a DSTU 4145 scalar that is zero or >= the curve order)");
            case DstuStatus.ErrInvalidArgument:
                throw new ArgumentException("an enum argument is outside its valid range (e.g. an unknown pwhash strength or key kind)");
            case DstuStatus.ErrUnsupportedVersion:
                throw new DstuException("sealed blob has an unsupported format version - written by an older or newer release");
            case DstuStatus.ErrChunkTooLarge:
                throw new DstuException("secretstream chunk too large - the input is corrupted");
            case DstuStatus.ErrBadChunkLength:
                throw new DstuException("non-final chunk of the wrong length - the input is corrupted");
            case DstuStatus.ErrTrailingData:
                throw new DstuException("trailing data after the secretstream's Final chunk");
            case DstuStatus.ErrUnsupportedParams:
                throw new DstuException("passphrase file names Argon2 parameters this build does not accept");
            case DstuStatus.ErrOutOfMemory:
                throw new DstuException("not enough memory for Argon2");
            case DstuStatus.ErrBadKeyLine:
                throw new DstuException("not a key line, or a damaged one");
            case DstuStatus.ErrWrongKeyKind:
                throw new DstuException("the line holds a key of another kind");
            case DstuStatus.ErrBufferTooSmall:
            case DstuStatus.ErrNullPointer:
            case DstuStatus.ErrInvalidLength:
            case DstuStatus.ErrPanic:
            default:
                throw new InvalidOperationException($"internal error in the DstuCore .NET binding ({status}) - please report this");
        }
    }
}
