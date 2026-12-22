import ua.dstucrypto.dstucore.SecretStream;
import ua.dstucrypto.dstucore.SecretStreamDecryptor;
import ua.dstucrypto.dstucore.SecretStreamEncryptor;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.stream.Stream;

/**
 * {@code crypto_secretstream}: encrypt/decrypt a file incrementally, chunk by chunk, via
 * {@link SecretStreamEncryptor}/{@link SecretStreamDecryptor} (D-118). The wire format matches
 * {@code uacrypt encrypt}/{@code decrypt} exactly - a file this writes is decryptable by the
 * {@code uacrypt} CLI and vice versa. Neither the plaintext nor the encrypted file is ever whole in
 * memory.
 */
final class SecretStreamFileExample {
    private SecretStreamFileExample() {
    }

    static void run() throws Exception {
        byte[] key = SecretStream.keygen();

        Path tempDir = Files.createTempDirectory("dstu-core-example");
        try {
            Path plainPath = tempDir.resolve("message.txt");
            Path encryptedPath = tempDir.resolve("message.enc");
            Path decryptedPath = tempDir.resolve("message.dec");
            byte[] line = "a message spread across more than one 8 KiB chunk\n".getBytes("UTF-8");
            try (OutputStream out = Files.newOutputStream(plainPath)) {
                for (int i = 0; i < 1000; i++) {
                    out.write(line);
                }
            }

            try (OutputStream fileOut = Files.newOutputStream(encryptedPath);
                    SecretStreamEncryptor enc = new SecretStreamEncryptor(key, fileOut)) {
                Files.copy(plainPath, enc);
                enc.complete();
            }

            // A cut or damaged file shows only when its bad chunk is reached: use the plaintext only
            // after copy returns.
            try (InputStream fileIn = Files.newInputStream(encryptedPath);
                    SecretStreamDecryptor dec = new SecretStreamDecryptor(key, fileIn)) {
                Files.copy(dec, decryptedPath);
            }

            // The example's own check; it does load both files.
            if (!Arrays.equals(Files.readAllBytes(decryptedPath), Files.readAllBytes(plainPath))) {
                throw new IllegalStateException("round trip failed");
            }

            System.out.println(Files.size(plainPath) + " bytes -> " + Files.size(encryptedPath)
                    + " bytes on disk, round-tripped OK");
        } finally {
            try (Stream<Path> files = Files.walk(tempDir)) {
                files.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }
}
