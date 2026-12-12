import ua.dstucrypto.dstucore.Sign431;

/** {@code crypto_sign431} (DSTU 4145 {@code m=431}, T-338): generate a signing keypair,
 * sign a message, verify it. */
final class Sign431Example {
    private Sign431Example() {
    }

    static void run() throws Exception {
        byte[] signingKey = Sign431.keygen();
        byte[] verifyingKey = Sign431.verifyingKey(signingKey);

        byte[] message = "a message whose origin and integrity matter".getBytes("UTF-8");
        byte[] signature = Sign431.sign(signingKey, message);
        if (!Sign431.verify(verifyingKey, message, signature)) {
            throw new IllegalStateException("verification failed");
        }
        System.out.println("signed and verified a " + message.length + "-byte message");

        if (!Sign431.verify(verifyingKey, "a different message".getBytes("UTF-8"), signature)) {
            System.out.println("signature over a different message correctly rejected");
        }
    }
}
