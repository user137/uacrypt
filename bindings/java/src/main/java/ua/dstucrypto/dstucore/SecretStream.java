package ua.dstucrypto.dstucore;

/**
 * {@code crypto_secretstream} - see {@link SecretStreamPushState}/{@link SecretStreamPullState}
 * for the raw, function-for-function state machine, or {@link SecretStreamEncryptor}/
 * {@link SecretStreamDecryptor} for the idiomatic {@code OutputStream}/{@code InputStream} pair
 * built on top of it.
 */
public final class SecretStream {
    // T-335/D-276: the shared API spec's sizes; ApiSpecTest checks each against the spec.
    public static final int KEY_BYTES = 32;
    public static final int HEADER_BYTES = 32;
    public static final int TAG_BYTES = 16;
    public static final int CHUNK_BYTES = 8192;
    public static final int FILE_PREFIX_BYTES = 33;
    public static final int RECORD_OVERHEAD_BYTES = 21;
    public static final int MAX_RECORD_BYTES = 8213;

    static {
        NativeLoader.ensureLoaded();
    }

    private SecretStream() {
    }

    /** Generates a fresh 32-byte master key from the OS CSPRNG. */
    public static native byte[] keygen();
}
