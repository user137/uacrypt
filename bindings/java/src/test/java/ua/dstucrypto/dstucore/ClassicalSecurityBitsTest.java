package ua.dstucrypto.dstucore;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T-334(a): each curve-based class's {@code CLASSICAL_SECURITY_BITS} equals the shared vector
 * ({@code crates/dstu-core/tests/vectors/classical_security_bits.json}), and only the m=163
 * {@link Sign} class is {@code @Deprecated}. Mirrors
 * {@code bindings/python/tests/test_classical_security_bits.py}.
 */
@SuppressWarnings("deprecation") // reads Sign's constant and annotation on purpose
class ClassicalSecurityBitsTest {
    private static int expected(String key) throws IOException {
        String json = new String(Files.readAllBytes(RepoRoot.find().resolve("crates").resolve("dstu-core")
                .resolve("tests").resolve("vectors").resolve("classical_security_bits.json")),
                StandardCharsets.UTF_8);
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\d+)").matcher(json);
        assertTrue(m.find(), key);
        return Integer.parseInt(m.group(1));
    }

    @Test
    void constantsMatchTheSharedVector() throws IOException {
        assertEquals(expected("sign"), Sign.CLASSICAL_SECURITY_BITS);
        assertEquals(expected("sign257"), Sign257.CLASSICAL_SECURITY_BITS);
        assertEquals(expected("sign431"), Sign431.CLASSICAL_SECURITY_BITS);
        assertEquals(expected("box"), Box.CLASSICAL_SECURITY_BITS);
        assertEquals(expected("box384"), Box384.CLASSICAL_SECURITY_BITS);
        assertEquals(expected("box512"), Box512.CLASSICAL_SECURITY_BITS);
    }

    @Test
    void anApplicationCanEnforceAMinimum() {
        assertTrue(Sign.CLASSICAL_SECURITY_BITS < 128);
        assertTrue(Sign257.CLASSICAL_SECURITY_BITS >= 128);
        assertTrue(Sign431.CLASSICAL_SECURITY_BITS >= 192);
    }

    @Test
    void onlyTheM163ClassIsDeprecated() {
        assertTrue(Sign.class.isAnnotationPresent(Deprecated.class));
        for (Class<?> current : new Class<?>[] {Sign257.class, Sign431.class, Box.class, Box384.class, Box512.class}) {
            assertFalse(current.isAnnotationPresent(Deprecated.class), current.getName());
        }
    }

    @Test
    void theDeprecatedClassStillWorks() {
        byte[] signingKey = Sign.keygen();
        byte[] message = "legacy".getBytes(StandardCharsets.UTF_8);
        assertTrue(Sign.verify(Sign.verifyingKey(signingKey), message, Sign.sign(signingKey, message)));
    }
}
