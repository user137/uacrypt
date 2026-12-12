package ua.dstucrypto.dstucore;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code crypto_sign431} (DSTU 4145 {@code m=431}) - {@code m=431} sibling of {@code crypto_sign}
 * (T-338). Correctness (round trip, determinism of the nonce derivation), rejection (wrong
 * message/wrong key), misuse (invalid signing key - zero/out-of-range, wrong-length verifying
 * key/signature).
 */
class Sign431Test {
    @Test
    void signVerifyRoundTrips() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] verifyingKey = Sign431.verifyingKey(signingKey);
        byte[] message = "a message whose origin and integrity matter".getBytes("UTF-8");
        byte[] signature = Sign431.sign(signingKey, message);
        assertTrue(Sign431.verify(verifyingKey, message, signature));
    }

    @Test
    void signingIsDeterministic() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] message = "same message every time".getBytes("UTF-8");
        assertArrayEquals(Sign431.sign(signingKey, message), Sign431.sign(signingKey, message));
    }

    @Test
    void wrongMessageIsRejected() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] verifyingKey = Sign431.verifyingKey(signingKey);
        byte[] signature = Sign431.sign(signingKey, "original message".getBytes("UTF-8"));
        assertFalse(Sign431.verify(verifyingKey, "a different message".getBytes("UTF-8"), signature));
    }

    @Test
    void wrongKeyIsRejected() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] otherVerifyingKey = Sign431.verifyingKey(Sign431.keygen());
        byte[] message = "message".getBytes("UTF-8");
        byte[] signature = Sign431.sign(signingKey, message);
        assertFalse(Sign431.verify(otherVerifyingKey, message, signature));
    }

    @Test
    void zeroSigningKeyIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Sign431.verifyingKey(new byte[54]));
    }

    @Test
    void wrongLengthSigningKeyIsRejected() {
        byte[] tooShort = "too short".getBytes();
        assertThrows(IllegalArgumentException.class, () -> Sign431.sign(tooShort, "message".getBytes()));
    }

    @Test
    void wrongLengthVerifyingKeyIsRejected() {
        byte[] tooShort = "too short".getBytes();
        assertThrows(IllegalArgumentException.class, () -> Sign431.verify(tooShort, "message".getBytes(), new byte[108]));
    }

    @Test
    void wrongLengthSignatureIsRejected() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] verifyingKey = Sign431.verifyingKey(signingKey);
        byte[] tooShort = "too short".getBytes();
        assertThrows(IllegalArgumentException.class, () -> Sign431.verify(verifyingKey, "message".getBytes(), tooShort));
    }
}
