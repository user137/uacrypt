package ua.dstucrypto.dstucore;

/**
 * Keys as the lines of text {@code uacrypt} keeps in its key files, so that one key file serves both
 * (T-348).
 *
 * <p>A kind is named as {@code uacrypt key-import --kind} takes it: {@code symmetric} (a {@link
 * SecretStream} key), or {@code sign163}, {@code sign257}, {@code sign431}, {@code box256}, {@code
 * box384}, {@code box512} followed by {@code -secret} or {@code -public}.
 */
public final class KeyLine {
    static {
        NativeLoader.ensureLoaded();
    }

    private KeyLine() {
    }

    /**
     * The line for {@code key}, final newline included. Only the key's length is checked. A line of a
     * secret kind is as secret as the key.
     *
     * @throws IllegalArgumentException for an unknown kind, or a key of another length
     */
    public static native byte[] encode(String kind, byte[] key);

    /**
     * The raw key in {@code line}, which must hold a key of {@code expectedKind}.
     *
     * @throws DstuException            for a damaged line, or a line of another kind
     * @throws IllegalArgumentException for an unknown kind
     */
    public static native byte[] decode(String expectedKind, byte[] line);
}
