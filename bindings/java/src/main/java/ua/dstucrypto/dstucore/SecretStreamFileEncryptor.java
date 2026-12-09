package ua.dstucrypto.dstucore;

/**
 * dstu-core's stream-file codec, encrypting side (T-284, D-208): the framing behind
 * {@link SecretStreamEncryptor}, for a caller that does its own I/O. Write {@link #prefix} first,
 * then one {@link #sealChunk} record per full {@value SecretStream#CHUNK_BYTES}-byte chunk, then
 * exactly one {@link #sealFinal} record. Public since T-335, as in every other binding.
 *
 * <p>{@link #close} releases the native handle; any call after it throws
 * {@link IllegalStateException}.
 */
public final class SecretStreamFileEncryptor implements AutoCloseable {
    static {
        NativeLoader.ensureLoaded();
    }

    private long handle;
    private final byte[] prefix;

    /** Starts a stream file under the 32-byte {@code key}. */
    public SecretStreamFileEncryptor(byte[] key) {
        byte[] out = new byte[SecretStream.FILE_PREFIX_BYTES];
        this.handle = nativeInit(key, out);
        this.prefix = out;
    }

    private SecretStreamFileEncryptor(long handle, byte[] prefix) {
        this.handle = handle;
        this.prefix = prefix;
    }

    /** A stream file sealed to a {@code crypto_box} public key (format v3, T-265/T-269). */
    public static SecretStreamFileEncryptor boxSeal(byte[] publicKey) {
        byte[] out = new byte[Box.SEAL_STREAM_PREFIX_BYTES];
        return new SecretStreamFileEncryptor(nativeBoxSeal(publicKey, out), out);
    }

    /** {@code crypto_box384} counterpart of {@link #boxSeal}. */
    public static SecretStreamFileEncryptor box384Seal(byte[] publicKey) {
        byte[] out = new byte[Box384.SEAL_STREAM_PREFIX_BYTES];
        return new SecretStreamFileEncryptor(nativeBox384Seal(publicKey, out), out);
    }

    /** {@code crypto_box512} counterpart of {@link #boxSeal}. */
    public static SecretStreamFileEncryptor box512Seal(byte[] publicKey) {
        byte[] out = new byte[Box512.SEAL_STREAM_PREFIX_BYTES];
        return new SecretStreamFileEncryptor(nativeBox512Seal(publicKey, out), out);
    }

    /**
     * A passphrase file (D-219/D-240). Runs Argon2id (256 MiB, t=3, about a second) on the calling
     * thread.
     */
    public static SecretStreamFileEncryptor passphraseSeal(byte[] passphrase) {
        byte[] out = new byte[Pwhash.PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES];
        return new SecretStreamFileEncryptor(nativePassphraseSeal(passphrase, out), out);
    }

    /** The bytes to write before the first record. */
    public byte[] prefix() {
        checkOpen();
        return prefix.clone();
    }

    /** Seals one full {@value SecretStream#CHUNK_BYTES}-byte chunk as a non-final record. */
    public byte[] sealChunk(byte[] chunk) {
        if (chunk.length != SecretStream.CHUNK_BYTES) {
            throw new IllegalArgumentException(
                "chunk must be exactly " + SecretStream.CHUNK_BYTES + " bytes, got " + chunk.length);
        }
        return sealChunk(chunk, 0);
    }

    /** Seals the chunk starting at {@code offset} of {@code src}, without copying the rest (T-276). */
    byte[] sealChunk(byte[] src, int offset) {
        checkOpen();
        return nativeSealChunk(handle, src, offset);
    }

    /** Seals {@code last} (at most {@value SecretStream#CHUNK_BYTES} bytes) as the {@code Final} record. */
    public byte[] sealFinal(byte[] last) {
        return sealFinal(last, last.length);
    }

    /** Seals the first {@code len} bytes of {@code src} as the {@code Final} record. */
    byte[] sealFinal(byte[] src, int len) {
        checkOpen();
        return nativeSealFinal(handle, src, len);
    }

    @Override
    public void close() {
        if (handle != 0) {
            nativeFree(handle);
            handle = 0;
        }
    }

    private void checkOpen() {
        if (handle == 0) {
            throw new IllegalStateException("SecretStreamFileEncryptor already closed");
        }
    }

    private static native long nativeInit(byte[] key, byte[] prefixOut);

    private static native long nativeBoxSeal(byte[] publicKey, byte[] prefixOut);

    private static native long nativeBox384Seal(byte[] publicKey, byte[] prefixOut);

    private static native long nativeBox512Seal(byte[] publicKey, byte[] prefixOut);

    private static native long nativePassphraseSeal(byte[] passphrase, byte[] prefixOut);

    private static native byte[] nativeSealChunk(long handle, byte[] src, int offset);

    private static native byte[] nativeSealFinal(long handle, byte[] src, int len);

    private static native void nativeFree(long handle);
}
