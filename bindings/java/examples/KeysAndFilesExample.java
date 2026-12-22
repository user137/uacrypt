import ua.dstucrypto.dstucore.Box384;
import ua.dstucrypto.dstucore.KeyLine;
import ua.dstucrypto.dstucore.Kupyna256Hasher;
import ua.dstucrypto.dstucore.SecretStream;
import ua.dstucrypto.dstucore.SecretStreamDecryptor;
import ua.dstucrypto.dstucore.SecretStreamEncryptor;
import ua.dstucrypto.dstucore.Sign257;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Writer;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.Arrays;

/**
 * Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
 * key, sign a large file. No file is ever whole in memory, and {@code uacrypt} can use every file
 * made here.
 */
final class KeysAndFilesExample {
    private static final int BUFFER_BYTES = 64 * 1024;

    private KeysAndFilesExample() {
    }

    /**
     * {@code directory} is an empty directory to leave the files in; {@code null} means a temporary
     * one.
     */
    static void run(String directory) throws Exception {
        if (directory != null) {
            runIn(Paths.get(directory));
            return;
        }
        Path tempDir = Files.createTempDirectory("dstu-core-example");
        try {
            runIn(tempDir);
        } finally {
            File[] files = tempDir.toFile().listFiles();
            if (files != null) {
                for (File file : files) {
                    Files.delete(file.toPath());
                }
            }
            Files.delete(tempDir);
        }
    }

    private static void runIn(Path dir) throws Exception {
        Path report = dir.resolve("report.bin");
        try (Writer writer = Files.newBufferedWriter(report, StandardCharsets.US_ASCII)) {
            for (int number = 0; number <= 20000; number++) {
                writer.write(String.format("line %05d of a report\n", number));
            }
        }

        keyInAFile(dir, report);
        passphrase(dir, report);
        toAPublicKey(dir, report);
        signALargeFile(dir, report);
    }

    /**
     * Never replaces a file that is already there. Only the owner can read the new one; on Windows
     * there is no such mode, and the rights come from the folder.
     */
    private static OutputStream createPrivate(Path path) throws IOException {
        Set<StandardOpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Channels.newOutputStream(Files.newByteChannel(
                    path, options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))));
        }
        return Channels.newOutputStream(Files.newByteChannel(path, options));
    }

    private static void saveKey(Path path, String kind, byte[] key) throws IOException {
        try (OutputStream out = createPrivate(path)) {
            out.write(KeyLine.encode(kind, key));
        }
    }

    /** Refuses a damaged file and a key of another kind. */
    private static byte[] loadKey(Path path, String kind) throws IOException {
        return KeyLine.decode(kind, Files.readAllBytes(path));
    }

    private static void copyInto(SecretStreamEncryptor encryptor, Path source) throws IOException {
        Files.copy(source, encryptor);
        // Writes the last chunk: without it nobody can decrypt the file.
        encryptor.complete();
    }

    /**
     * A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its
     * real name after the last chunk is checked.
     */
    private static void saveDecrypted(SecretStreamDecryptor decryptor, Path target) throws IOException {
        Path part = target.resolveSibling(target.getFileName() + ".part");
        OutputStream out = createPrivate(part);
        try {
            try (out) {
                decryptor.transferTo(out);
            }
            Files.move(part, target, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(part);
        }
    }

    private static void keyInAFile(Path dir, Path report) throws IOException {
        saveKey(dir.resolve("symmetric.key"), "symmetric", SecretStream.keygen());

        byte[] key = loadKey(dir.resolve("symmetric.key"), "symmetric");
        try (OutputStream out = Files.newOutputStream(dir.resolve("report.enc"));
                SecretStreamEncryptor encryptor = new SecretStreamEncryptor(key, out)) {
            copyInto(encryptor, report);
        }
        System.out.println("saved a key, loaded it and encrypted a file with it");
    }

    private static void passphrase(Path dir, Path report) throws IOException {
        // Each side runs Argon2id once: about a second and 256 MiB of memory.
        byte[] secret = "correct horse battery staple".getBytes(StandardCharsets.UTF_8);
        Path encrypted = dir.resolve("report.pass");
        try (OutputStream out = Files.newOutputStream(encrypted);
                SecretStreamEncryptor encryptor = SecretStreamEncryptor.forPassphrase(secret, out)) {
            copyInto(encryptor, report);
        }

        try (InputStream in = Files.newInputStream(encrypted);
                SecretStreamDecryptor decryptor = SecretStreamDecryptor.forPassphrase(secret, in)) {
            saveDecrypted(decryptor, dir.resolve("report.from-pass"));
        }
        System.out.println("encrypted and decrypted a file with a passphrase");
    }

    private static void toAPublicKey(Path dir, Path report) throws IOException {
        byte[] generated = Box384.keygen();
        saveKey(dir.resolve("box-secret.key"), "box384-secret", generated);
        saveKey(dir.resolve("box-public.key"), "box384-public", Box384.publicKey(generated));

        // The sender needs the public key only.
        byte[] publicKey = loadKey(dir.resolve("box-public.key"), "box384-public");
        Path encrypted = dir.resolve("report.box");
        try (OutputStream out = Files.newOutputStream(encrypted);
                SecretStreamEncryptor encryptor = SecretStreamEncryptor.forBox384(publicKey, out)) {
            copyInto(encryptor, report);
        }

        byte[] secretKey = loadKey(dir.resolve("box-secret.key"), "box384-secret");
        try (InputStream in = Files.newInputStream(encrypted);
                SecretStreamDecryptor decryptor = SecretStreamDecryptor.forBox384(secretKey, in)) {
            saveDecrypted(decryptor, dir.resolve("report.from-box"));
        }
        System.out.println("encrypted a file to a public key and decrypted it with the secret key");
    }

    private static byte[] hashFile(Path path) throws IOException {
        byte[] buffer = new byte[BUFFER_BYTES];
        try (InputStream in = Files.newInputStream(path); Kupyna256Hasher hasher = new Kupyna256Hasher()) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                // Only the bytes this read gave: the rest of the buffer is old data.
                hasher.update(Arrays.copyOf(buffer, read));
            }
            return hasher.finish();
        }
    }

    private static void signALargeFile(Path dir, Path report) throws IOException {
        byte[] signingKey = Sign257.keygen();
        byte[] verifyingKey = Sign257.verifyingKey(signingKey);
        saveKey(dir.resolve("sign-secret.key"), "sign257-secret", signingKey);
        saveKey(dir.resolve("sign-public.key"), "sign257-public", verifyingKey);

        byte[] signature = Sign257.signDigest(signingKey, hashFile(report));
        Files.write(dir.resolve("report.sig"), signature);

        if (!Sign257.verifyDigest(verifyingKey, hashFile(report), signature)) {
            throw new IllegalStateException("the signature does not match the file");
        }
        System.out.println("hashed a file in parts, signed the hash and verified the signature");
    }
}
