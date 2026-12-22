package ua.dstucrypto.dstucore;

/**
 * {@code crypto_sign} - DSTU 4145, deterministic nonce, no RNG dependency for signing itself (only
 * {@link #keygen} touches the OS CSPRNG). Keys are fixed-length byte encodings: a 21-byte signing
 * key, a 42-byte uncompressed verifying key ({@code x || y}), a 42-byte signature ({@code s || r}).
 *
 * @deprecated DSTU 4145 m=163 gives about 80-bit security; use {@link Sign257} for new keys.
 */
@Deprecated
public final class Sign {
    // T-335/D-276: the shared API spec's sizes; ApiSpecTest checks each against the spec.
    public static final int PRIVATE_KEY_BYTES = 21;
    public static final int PUBLIC_KEY_BYTES = 42;
    public static final int SIGNATURE_BYTES = 42;
    public static final int DIGEST_BYTES = 32;

    static {
        NativeLoader.ensureLoaded();
    }

    /**
     * Classical (pre-quantum, generic-attack) security level of {@code crypto_sign}, in bits (T-334);
     * compare it against an application's own minimum.
     */
    public static final int CLASSICAL_SECURITY_BITS = 80;

    private Sign() {
    }

    /** Generates a fresh 21-byte signing key from the OS CSPRNG, uniform over the valid key range. */
    public static native byte[] keygen();

    /** Derives the 42-byte public verifying key for {@code signingKey} - safe to share/publish. */
    public static native byte[] verifyingKey(byte[] signingKey);

    /**
     * Signs {@code message} under {@code signingKey}. Returns a 42-byte signature.
     * An empty message is refused with an argument error.
     */
    public static native byte[] sign(byte[] signingKey, byte[] message);

    /**
     * Verifies {@code signature} against {@code message} under {@code verifyingKey}. Returns {@code true}/{@code false} rather than throwing.
     * An empty message never verifies.
     */
    public static native boolean verify(byte[] verifyingKey, byte[] message, byte[] signature);

    /**
     * Signs a precomputed 32-byte Kupyna-256 {@code digest} instead of a message - for a caller
     * that hashed the data itself (a large file, streamed). Returns a 42-byte signature.
     * Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest does not show it (D-287).
     */
    public static native byte[] signDigest(byte[] signingKey, byte[] digest);

    /**
     * Verifies {@code signature} over a precomputed 32-byte {@code digest}. Returns {@code true}/{@code false}, as {@link #verify} does.
     * A digest does not show that the message was empty, which DSTU 4145 excludes: check that first (D-287).
     */
    public static native boolean verifyDigest(byte[] verifyingKey, byte[] digest, byte[] signature);
}
