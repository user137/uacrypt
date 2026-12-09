package ua.dstucrypto.dstucore;

/**
 * dstu-core's stream-file codec, decrypting side (T-284, D-208): the checks behind
 * {@link SecretStreamDecryptor}, for a caller that does its own I/O. Repeatedly read exactly
 * {@link #nextLen} bytes and {@link #feed} them; at end of input call {@link #finish}, which
 * returns the {@code Final} chunk's plaintext or throws {@link DstuException} if the stream is
 * truncated. Public since T-335, as in every other binding.
 *
 * <p>{@link #close} releases the native handle; any call after it throws
 * {@link IllegalStateException}.
 */
public final class SecretStreamFileDecryptor implements AutoCloseable {
    static {
        NativeLoader.ensureLoaded();
    }

    private long handle;

    /** Opens a stream file under the 32-byte {@code key}; feed it from the file's first byte. */
    public SecretStreamFileDecryptor(byte[] key) {
        this.handle = nativeNew(key);
    }

    private SecretStreamFileDecryptor(long handle) {
        this.handle = handle;
    }

    /**
     * Opens a {@code crypto_box} stream: {@code prefix} is its first
     * {@value Box#OPEN_STREAM_PREFIX_BYTES} bytes; feed the rest.
     */
    public static SecretStreamFileDecryptor boxOpen(byte[] secretKey, byte[] prefix) {
        return new SecretStreamFileDecryptor(nativeBoxOpen(secretKey, prefix));
    }

    /** {@code crypto_box384} counterpart of {@link #boxOpen}. */
    public static SecretStreamFileDecryptor box384Open(byte[] secretKey, byte[] prefix) {
        return new SecretStreamFileDecryptor(nativeBox384Open(secretKey, prefix));
    }

    /** {@code crypto_box512} counterpart of {@link #boxOpen}. */
    public static SecretStreamFileDecryptor box512Open(byte[] secretKey, byte[] prefix) {
        return new SecretStreamFileDecryptor(nativeBox512Open(secretKey, prefix));
    }

    /**
     * Opens a passphrase file: {@code header} is its first
     * {@value Pwhash#PASSPHRASE_FILE_HEADER_BYTES} bytes, checked before Argon2 runs; feed the
     * rest.
     */
    public static SecretStreamFileDecryptor passphraseOpen(byte[] header, byte[] passphrase) {
        return new SecretStreamFileDecryptor(nativePassphraseOpen(header, passphrase));
    }

    /** How many bytes the next {@link #feed} takes. */
    public int nextLen() {
        checkOpen();
        return nativeNextLen(handle);
    }

    /**
     * Consumes exactly {@link #nextLen} bytes; returns the plaintext of a verified non-final
     * record, else an empty array.
     */
    public byte[] feed(byte[] data) {
        checkOpen();
        return nativeFeed(handle, data);
    }

    /** End of input: the {@code Final} chunk's plaintext, or {@link DstuException} if truncated. */
    public byte[] finish() {
        checkOpen();
        return nativeFinish(handle);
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
            throw new IllegalStateException("SecretStreamFileDecryptor already closed");
        }
    }

    private static native long nativeNew(byte[] key);

    private static native long nativeBoxOpen(byte[] secretKey, byte[] prefix);

    private static native long nativeBox384Open(byte[] secretKey, byte[] prefix);

    private static native long nativeBox512Open(byte[] secretKey, byte[] prefix);

    private static native long nativePassphraseOpen(byte[] header, byte[] passphrase);

    private static native int nativeNextLen(long handle);

    private static native byte[] nativeFeed(long handle, byte[] data);

    private static native byte[] nativeFinish(long handle);

    private static native void nativeFree(long handle);
}
