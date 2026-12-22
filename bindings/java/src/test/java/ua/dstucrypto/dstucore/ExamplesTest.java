package ua.dstucrypto.dstucore;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The programs in {@code examples/} compile and run, and the files {@code keys-and-files} makes work
 * in the real {@code uacrypt} (T-349). Maven does not build that folder, so this test does.
 */
class ExamplesTest {
    @TempDir
    static Path classes;

    @TempDir
    Path dir;

    private static Path java() {
        return Paths.get(System.getProperty("java.home"), "bin", "java");
    }

    @BeforeAll
    static void compileExamples() throws IOException {
        List<String> args = new ArrayList<>(Arrays.asList("-encoding", "UTF-8", "-cp",
                Paths.get("target", "classes").toString(), "-d", classes.toString()));
        try (Stream<Path> sources = Files.list(Paths.get("examples"))) {
            sources.map(Path::toString).filter(name -> name.endsWith(".java")).forEach(args::add);
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests need a JDK, not a JRE");
        assertEquals(0, compiler.run(null, null, null, args.toArray(new String[0])));
    }

    /** Runs a program in {@link #dir}; its output goes to a file there. */
    private int run(List<String> command) throws IOException, InterruptedException {
        return new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true)
                .redirectOutput(dir.resolve("output.txt").toFile()).start().waitFor();
    }

    private int runExample(String... args) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(Arrays.asList(java().toString(), "-cp",
                Paths.get("target", "classes").toAbsolutePath() + File.pathSeparator + classes.toAbsolutePath(),
                "Main"));
        command.addAll(Arrays.asList(args));
        return run(command);
    }

    private String output() throws IOException {
        return new String(Files.readAllBytes(dir.resolve("output.txt")), StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @ValueSource(strings = {"secretbox", "box", "box384", "box512", "secretstream-file", "keys-and-files", "sign",
        "sign257", "sign431", "password-hashing", "misc"})
    void exampleRuns(String name) throws Exception {
        int status = runExample(name);
        assertEquals(0, status, output());
    }

    @Test
    void uacryptAcceptsTheFilesOfKeysAndFiles() throws Exception {
        Path target = RepoRoot.find().resolve("target");
        Path uacrypt = Stream.of("debug/uacrypt.exe", "release/uacrypt.exe", "debug/uacrypt", "release/uacrypt")
                .map(target::resolve).filter(Files::isRegularFile).findFirst().orElse(null);
        Assumptions.assumeTrue(uacrypt != null || System.getenv("CI") != null,
                "uacrypt binary not built (cargo build -p uacrypt)");
        assertNotNull(uacrypt, "CI must build uacrypt first");

        int made = runExample("keys-and-files", dir.toString());
        assertEquals(0, made, output());
        Files.write(dir.resolve("pw.txt"), "correct horse battery staple\n".getBytes(StandardCharsets.UTF_8));
        for (String line : new String[] {
            "decrypt --key symmetric.key --in report.enc --out report.1",
            "decrypt --passphrase-file pw.txt --in report.pass --out report.2",
            "box-open --key box-secret.key --in report.box --out report.3",
            "verify --key sign-public.key --in report.bin --sig report.sig"}) {
            List<String> command = new ArrayList<>();
            command.add(uacrypt.toString());
            command.addAll(Arrays.asList(line.split(" ")));
            int status = run(command);
            assertEquals(0, status, line + ": " + output());
        }

        byte[] report = Files.readAllBytes(dir.resolve("report.bin"));
        for (String name : new String[] {"report.1", "report.2", "report.3", "report.from-pass", "report.from-box"}) {
            assertArrayEquals(report, Files.readAllBytes(dir.resolve(name)), name);
        }
        try (Stream<Path> files = Files.list(dir)) {
            List<String> names = files.map(Path::toString).collect(Collectors.toList());
            assertFalse(names.stream().anyMatch(name -> name.endsWith(".part")), names.toString());
        }
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            for (String name : new String[] {"symmetric.key", "report.from-pass"}) {
                assertEquals(
                        "rw-------",
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve(name))),
                        name);
            }
        }
    }

    @Test
    void keysAndFilesNeverReplacesAFile() throws Exception {
        byte[] before = "already here".getBytes(StandardCharsets.UTF_8);
        for (String name : new String[] {"symmetric.key", "report.from-pass.part"}) {
            Path folder = Files.createDirectory(dir.resolve("with-" + name));
            Files.write(folder.resolve(name), before);
            assertNotEquals(0, runExample("keys-and-files", folder.toString()), name);
            assertArrayEquals(before, Files.readAllBytes(folder.resolve(name)), name);
        }
    }
}
