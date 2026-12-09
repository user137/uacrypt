package ua.dstucrypto.dstucore;

/**
 * Re-runs dstu_core's official-vector self-check against this exact compiled native build.
 */
public final class SelfTest {
    static {
        NativeLoader.ensureLoaded();
    }

    private SelfTest() {
    }

    /**
     * Throws {@link DstuException} naming which primitive(s) failed, if any.
     */
    public static native void run();
}
