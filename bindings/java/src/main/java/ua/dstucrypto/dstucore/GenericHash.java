package ua.dstucrypto.dstucore;

/**
 * {@code crypto_generichash} - Kupyna-256/384/512. One-shot methods for a whole in-memory message;
 * see {@link Kupyna256Hasher}/{@link Kupyna384Hasher}/{@link Kupyna512Hasher} for an incremental,
 * streamed digest of the same construction.
 */
public final class GenericHash {
    // T-335/D-276: the shared API spec's sizes; ApiSpecTest checks each against the spec.
    public static final int HASH256_BYTES = 32;
    public static final int HASH384_BYTES = 48;
    public static final int HASH512_BYTES = 64;

    static {
        NativeLoader.ensureLoaded();
    }

    private GenericHash() {
    }

    /** Computes the 32-byte Kupyna-256 digest of {@code message}. */
    public static native byte[] hash256(byte[] message);

    /** Computes the 48-byte Kupyna-384 digest of {@code message}. */
    public static native byte[] hash384(byte[] message);

    /** Computes the 64-byte Kupyna-512 digest of {@code message}. */
    public static native byte[] hash512(byte[] message);
}
