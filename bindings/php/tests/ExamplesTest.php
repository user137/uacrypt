<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Every script in examples/ runs, and the files keys-and-files.php makes work in the real uacrypt
 * (T-349).
 */
final class ExamplesTest extends TestCase
{
    private const EXAMPLES = __DIR__ . '/../examples';

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/dstu_core_php_test_' . bin2hex(random_bytes(8));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        array_map('unlink', glob("{$this->dir}/*"));
        rmdir($this->dir);
    }

    /**
     * @param list<string> $command
     * @return array{int, string}
     */
    private function execute(array $command): array
    {
        $output = "{$this->dir}/output.txt";
        $process = proc_open($command, [1 => ['file', $output, 'w'], 2 => ['file', $output, 'a']], $pipes, $this->dir);
        $status = proc_close($process);

        return [$status, (string) file_get_contents($output)];
    }

    /** @return array{int, string} */
    private function runExample(string $name, string ...$args): array
    {
        // PHP does not tell a script which file an extension came from: take the newest build.
        $built = [];
        foreach (['debug', 'release'] as $profile) {
            foreach (['dstu_core_php.dll', 'libdstu_core_php.so', 'libdstu_core_php.dylib'] as $file) {
                $path = dirname(__DIR__) . "/target/{$profile}/{$file}";
                if (is_file($path)) {
                    $built[$path] = filemtime($path);
                }
            }
        }
        self::assertNotEmpty($built, 'no built extension under target/');
        arsort($built);

        $extension = 'extension=' . array_key_first($built);

        return $this->execute([PHP_BINARY, '-d', $extension, self::EXAMPLES . "/{$name}", ...$args]);
    }

    /** @return array<string, array{string}> */
    public static function examples(): array
    {
        $names = array_map('basename', glob(self::EXAMPLES . '/*.php'));

        return array_combine($names, array_map(fn($name) => [$name], $names));
    }

    #[DataProvider('examples')]
    public function testExampleRuns(string $name): void
    {
        [$status, $output] = $this->runExample($name);
        self::assertSame(0, $status, $output);
        self::assertStringNotContainsString('Warning', $output);
    }

    public function testUacryptAcceptsTheFilesOfKeysAndFiles(): void
    {
        $uacrypt = null;
        foreach (['release/uacrypt.exe', 'release/uacrypt', 'debug/uacrypt.exe', 'debug/uacrypt'] as $name) {
            $path = dirname(__DIR__, 3) . "/target/{$name}";
            $uacrypt ??= is_file($path) ? $path : null;
        }
        if ($uacrypt === null) {
            self::assertFalse(getenv('CI'), 'CI must build uacrypt first');
            $this->markTestSkipped('uacrypt binary not built (cargo build -p uacrypt --release)');
        }
        [$status, $output] = $this->runExample('keys-and-files.php', $this->dir);
        self::assertSame(0, $status, $output);

        file_put_contents("{$this->dir}/pw.txt", "correct horse battery staple\n");
        foreach ([
            'decrypt --key symmetric.key --in report.enc --out report.1',
            'decrypt --passphrase-file pw.txt --in report.pass --out report.2',
            'box-open --key box-secret.key --in report.box --out report.3',
            'verify --key sign-public.key --in report.bin --sig report.sig',
        ] as $line) {
            [$status, $output] = $this->execute([$uacrypt, ...explode(' ', $line)]);
            self::assertSame(0, $status, "{$line}: {$output}");
        }

        foreach (['report.1', 'report.2', 'report.3', 'report.from-pass', 'report.from-box'] as $name) {
            self::assertFileEquals("{$this->dir}/report.bin", "{$this->dir}/{$name}");
        }
        self::assertSame([], glob("{$this->dir}/*.part"));
        if (PHP_OS_FAMILY !== 'Windows') {
            foreach (['symmetric.key', 'report.from-pass'] as $name) {
                self::assertSame(0600, fileperms("{$this->dir}/{$name}") & 0777, $name);
            }
        }
    }

    #[DataProvider('filesTheExampleCreates')]
    public function testKeysAndFilesNeverReplacesAFile(string $name): void
    {
        file_put_contents("{$this->dir}/{$name}", 'already here');
        [$status] = $this->runExample('keys-and-files.php', $this->dir);
        self::assertNotSame(0, $status);
        self::assertStringEqualsFile("{$this->dir}/{$name}", 'already here');
    }

    /** @return list<array{string}> */
    public static function filesTheExampleCreates(): array
    {
        return [['symmetric.key'], ['report.from-pass.part']];
    }
}
