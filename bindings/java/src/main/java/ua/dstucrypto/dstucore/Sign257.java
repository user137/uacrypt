package ua.dstucrypto.dstucore;

/**
 * {@code crypto_sign257} - DSTU 4145 {@code m=257} (T-199/T-204), the curve real Diia-issued
 * qualified signatures use. Same shape as {@link Sign}, a distinct class - not interchangeable
 * with {@code crypto_sign}'s {@code m=163}. Deterministic nonce, no RNG dependency for signing
 * itself (only {@link #keygen} touches the OS CSPRNG). Keys are fixed-length byte encodings: a
 * 33-byte signing key, a 66-byte uncompressed verifying key ({@code x || y}), a 66-byte signature
 * ({@code s || r}).
 */
public final class Sign257 {
    // T-335/D-276: the shared API spec's sizes; ApiSpecTest checks each against the spec.
    public static final int PRIVATE_KEY_BYTES = 33;
    public static final int PUBLIC_KEY_BYTES = 66;
    public static final int SIGNATURE_BYTES = 66;
    public static final int DIGEST_BYTES = 32;

    static {
        NativeLoader.ensureLoaded();
    }

    /**
     * Classical (pre-quantum, generic-attack) security level of {@code crypto_sign257}, in bits (T-334);
     * compare it against an application's own minimum.
     */
    public static final int CLASSICAL_SECURITY_BITS = 128;

    private Sign257() {
    }

    /** Generates a fresh 33-byte signing key from the OS CSPRNG, uniform over the valid key range. */
    public static native byte[] keygen();

    /** Derives the 66-byte public verifying key for {@code signingKey} - safe to share/publish. */
    public static native byte[] verifyingKey(byte[] signingKey);

    /**
     * Signs {@code message} under {@code signingKey}. Returns a 66-byte signature.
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
     * that hashed the data itself (a large file, streamed). Returns a 66-byte signature.
     * Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest does not show it (D-287).
     */
    public static native byte[] signDigest(byte[] signingKey, byte[] digest);

    /**
     * Verifies {@code signature} over a precomputed 32-byte {@code digest}. Returns {@code true}/{@code false}, as {@link #verify} does.
     * A digest does not show that the message was empty, which DSTU 4145 excludes: check that first (D-287).
     */
    public static native boolean verifyDigest(byte[] verifyingKey, byte[] digest, byte[] signature);
}
