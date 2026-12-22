<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * crypto_secretstream - both the low-level DstuCoreSecretStreamPushState/PullState (step 2) and
 * the idiomatic DstuCoreSecretStreamEncryptor/Reader pipeline (step 3, D-118/D-143). Three
 * categories per D-64/D-65: correctness (round trip across chunk-boundary sizes, plus real
 * byte-for-byte interop with `uacrypt encrypt`/`decrypt`'s own wire format), rejection (tamper,
 * oversized chunk, trailing data), misuse (wrong-length key, write-after-close).
 */
final class SecretstreamTest extends TestCase
{
    private static function findUacrypt(): ?string
    {
        $repoRoot = dirname(__DIR__, 3);
        foreach (['release', 'debug'] as $profile) {
            foreach (['uacrypt.exe', 'uacrypt'] as $name) {
                $path = "{$repoRoot}/target/{$profile}/{$name}";
                if (is_file($path)) {
                    return $path;
                }
            }
        }

        return null;
    }

    /** @return resource */
    private static function memoryStream(string $initial = ''): mixed
    {
        $s = fopen('php://memory', 'w+b');
        if ($initial !== '') {
            fwrite($s, $initial);
            rewind($s);
        }

        return $s;
    }

    public static function chunkBoundarySizes(): array
    {
        return [
            [0], [1], [100], [8 * 1024], [8 * 1024 + 1], [8 * 1024 * 3], [8 * 1024 * 3 + 777],
        ];
    }

    #[DataProvider('chunkBoundarySizes')]
    public function testRoundTripsAcrossChunkBoundaries(int $size): void
    {
        $key = dstu_core_secretstream_keygen();
        // PHP's own random_bytes() rejects a zero length (ValueError), unlike Ruby's
        // Random.bytes(0)/Python's os.urandom(0) - special-case it rather than skipping the
        // size-0 boundary case entirely.
        $plaintext = $size === 0 ? '' : random_bytes($size);

        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, function ($w) use ($plaintext) {
            $step = 777;
            for ($i = 0; $i < strlen($plaintext); $i += $step) {
                $w->write(substr($plaintext, $i, $step));
            }
        });

        rewind($out);
        $result = DstuCoreSecretStreamDecryptor::withStream($key, $out, fn($r) => $r->readAll());
        fclose($out);
        $this->assertSame($plaintext, $result);
    }

    public function testInteroperatesWithTheRealUacryptCliInBothDirections(): void
    {
        $uacrypt = self::findUacrypt();
        if ($uacrypt === null) {
            self::assertFalse(getenv('CI'), 'CI must build uacrypt first');
            $this->markTestSkipped('uacrypt binary not built (cargo build -p uacrypt --release)');
        }

        $key = dstu_core_secretstream_keygen();
        $plaintext = random_bytes(8 * 1024 * 2 + 555);

        $tmpDir = sys_get_temp_dir() . '/dstu_core_php_test_' . bin2hex(random_bytes(8));
        mkdir($tmpDir);

        try {
            $rawKeyFile = "{$tmpDir}/key.bin";
            file_put_contents($rawKeyFile, $key);
            // uacrypt reads typed key files (D-212): convert the raw key once.
            $keyFile = "{$tmpDir}/key.txt";
            $this->runUacrypt($uacrypt, ['key-import', '--kind', 'symmetric', '--in', $rawKeyFile, '--out', $keyFile]);

            $plainFile = "{$tmpDir}/plain.bin";
            file_put_contents($plainFile, $plaintext);

            $phpEncrypted = "{$tmpDir}/php_encrypted.bin";
            $out = fopen($phpEncrypted, 'wb');
            DstuCoreSecretStreamEncryptor::withStream($key, $out, function ($w) use ($plaintext) {
                $w->write($plaintext);
            });
            fclose($out);

            $uacryptDecrypted = "{$tmpDir}/uacrypt_decrypted.bin";
            $this->runUacrypt($uacrypt, ['decrypt', '--key', $keyFile, '--in', $phpEncrypted, '--out', $uacryptDecrypted]);
            $this->assertSame($plaintext, file_get_contents($uacryptDecrypted));

            $uacryptEncrypted = "{$tmpDir}/uacrypt_encrypted.bin";
            $this->runUacrypt($uacrypt, ['encrypt', '--key', $keyFile, '--in', $plainFile, '--out', $uacryptEncrypted]);
            $in = fopen($uacryptEncrypted, 'rb');
            $result = DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
            fclose($in);
            $this->assertSame($plaintext, $result);
        } finally {
            array_map('unlink', glob("{$tmpDir}/*"));
            rmdir($tmpDir);
        }
    }

    private function runUacrypt(string $uacrypt, array $args): void
    {
        $cmd = array_merge([$uacrypt], $args);
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $process = proc_open($cmd, $descriptors, $pipes);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        $this->assertSame(0, $exitCode, "uacrypt failed: {$stderr}");
    }

    public function testRejectsATamperedChunk(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write('secret message'));
        rewind($out);
        $data = stream_get_contents($out);
        fclose($out);
        $data[strlen($data) - 1] = chr(ord($data[-1]) ^ 1);

        $in = self::memoryStream($data);
        $this->expectException(DstuCoreException::class);
        DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
    }

    public function testRejectsATruncatedStream(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write(str_repeat('x', 20000)));
        rewind($out);
        $truncated = substr(stream_get_contents($out), 0, 100);
        fclose($out);

        $in = self::memoryStream($truncated);
        $this->expectException(DstuCoreException::class);
        DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
    }

    public function testReadingAgainAfterATruncationErrorStillFails(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write(str_repeat('x', 20000)));
        rewind($out);
        $truncated = substr(stream_get_contents($out), 0, 100);
        fclose($out);

        $in = self::memoryStream($truncated);
        DstuCoreSecretStreamDecryptor::withStream($key, $in, function ($r): void {
            foreach ([1, 2] as $attempt) {
                try {
                    $r->readAll();
                    $this->fail("read {$attempt} should fail");
                } catch (DstuCoreException|\ValueError $e) {
                    $this->assertNotSame('', $e->getMessage());
                }
            }
        });
    }

    /** T-224: the values a signed 32-bit reader would see as negative are refused too. */
    public static function oversizedDeclaredLengths(): array
    {
        return [[8193], [0x7FFFFFFF], [0x80000000], [0xFFFFFFFF]];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('oversizedDeclaredLengths')]
    public function testRejectsAnOversizedDeclaredChunkLength(int $declared): void
    {
        $key = dstu_core_secretstream_keygen();
        $push = new DstuCoreSecretStreamPushState($key);
        $malicious = chr(2) . $push->header() . pack('C', DSTU_CORE_SECRETSTREAM_TAG_FINAL) . pack('V', $declared);

        $in = self::memoryStream($malicious);
        $this->expectException(DstuCoreException::class);
        $this->expectExceptionMessageMatches('/too large/');
        DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
    }

    public function testRejectsTrailingDataAfterFinal(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write('msg'));
        rewind($out);
        $data = stream_get_contents($out) . 'unexpected trailing bytes';
        fclose($out);

        $in = self::memoryStream($data);
        $this->expectException(DstuCoreException::class);
        $this->expectExceptionMessageMatches('/trailing/');
        DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
    }

    public function testLeavesTheStreamUnfinalizedWhenTheCallbackThrowsMidWrite(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        try {
            DstuCoreSecretStreamEncryptor::withStream($key, $out, function ($w) {
                $w->write('chunk one');
                throw new RuntimeException('simulated failure mid-stream');
            });
            $this->fail('expected RuntimeException');
        } catch (RuntimeException $e) {
            $this->assertSame('simulated failure mid-stream', $e->getMessage());
        }

        rewind($out);
        $this->expectException(DstuCoreException::class);
        DstuCoreSecretStreamDecryptor::withStream($key, $out, fn($r) => $r->readAll());
    }

    /** D-208: the same files every reader (uacrypt and all 8 bindings) is tested against. */
    public static function sharedStreamFileVectors(): array
    {
        $path = dirname(__DIR__, 3) . '/crates/dstu-core/tests/vectors/secretstream-file/v2.json';
        $vectors = json_decode(file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
        $cases = [];
        foreach ($vectors['cases'] as $case) {
            $cases[$case['name']] = [$vectors['key_hex'], $case];
        }

        return $cases;
    }

    #[DataProvider('sharedStreamFileVectors')]
    public function testSharedStreamFileVector(string $keyHex, array $case): void
    {
        $key = hex2bin($keyHex);
        $in = self::memoryStream((string) hex2bin($case['file_hex']));
        if ($case['expect'] === 'ok') {
            $result = DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
            $this->assertSame((string) hex2bin($case['plaintext_hex']), $result);

            return;
        }
        $messages = [
            'unsupported_version' => '/unsupported stream format version/',
            'bad_chunk_length' => '/non-final chunk/',
            'truncated' => '/truncated/',
            'auth' => '/authentication failed/',
            'trailing_data' => '/trailing data/',
            'oversized_chunk' => '/chunk too large/',
            'unknown_tag' => '/unrecognized chunk tag/',
        ];
        $this->assertArrayHasKey($case['expect'], $messages, "unknown expect value {$case['expect']}");
        $this->expectException(DstuCoreException::class);
        $this->expectExceptionMessageMatches($messages[$case['expect']]);
        DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll());
    }

    public function testWritesTheFormatVersionFirst(): void
    {
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream(dstu_core_secretstream_keygen(), $out, fn($w) => $w->write('x'));
        rewind($out);
        $this->assertSame(2, ord(fread($out, 1)));
    }

    public function testRejectsATruncatedEightByteAuthTag(): void
    {
        // T-238: an 8-byte prefix of a real tag used to verify through the core's 8..=32 range.
        $key = dstu_core_secretstream_keygen();
        $push = new DstuCoreSecretStreamPushState($key);
        [$ciphertext, $authTag] = $push->push(DSTU_CORE_SECRETSTREAM_TAG_FINAL, 'secret');
        $pull = new DstuCoreSecretStreamPullState($key, $push->header());
        // A wrong-length argument, like a key (T-335's categories).
        try {
            $pull->pull(DSTU_CORE_SECRETSTREAM_TAG_FINAL, $ciphertext, substr($authTag, 0, 8));
            $this->fail('a truncated auth tag was accepted');
        } catch (\ValueError $e) {
            $this->assertStringContainsString('length', $e->getMessage());
        }
        $this->assertFalse($pull->is_finalized());
    }

    public function testRejectsAWrongLengthKey(): void
    {
        $this->expectException(\ValueError::class);
        new DstuCoreSecretStreamPushState('too short');
    }

    public function testRejectsWriteAfterClose(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        $writer = new DstuCoreSecretStreamEncryptor($key, $out);
        $writer->write('data');
        $writer->close();
        $this->expectException(ValueError::class);
        $writer->write('more data');
    }

    /** T-274: a sink that refuses writes makes the writer throw, not return normally. */
    public function testAReadOnlySinkThrows(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'dstu');
        $readOnly = fopen($path, 'rb');
        try {
            $this->expectException(DstuCoreException::class);
            $this->expectExceptionMessageMatches('/write to the output stream/');
            new DstuCoreSecretStreamEncryptor(dstu_core_secretstream_keygen(), $readOnly);
        } finally {
            fclose($readOnly);
            unlink($path);
        }
    }

    /** docs/api-spec.md: a write after close is a state error, a number out of range an argument one. */
    public function testMisuseIsAValueError(): void
    {
        $writer = new DstuCoreSecretStreamEncryptor(dstu_core_secretstream_keygen(), self::memoryStream());
        $writer->close();
        $push = new DstuCoreSecretStreamPushState(dstu_core_secretstream_keygen());
        $calls = [
            '/closed stream/' => fn() => $writer->write('late'),
            '/tag is out of range/' => fn() => $push->push(256, 'x'),
            '/tag is out of/' => fn() => $push->push(-1, 'x'),
        ];
        foreach ($calls as $message => $call) {
            try {
                $call();
                $this->fail("expected a ValueError matching $message");
            } catch (ValueError $e) {
                $this->assertMatchesRegularExpression($message, $e->getMessage());
            }
        }
    }

    /** T-274: a short write throws and no Final record follows it. */
    public function testAShortWriteThrowsAndWritesNoFinal(): void
    {
        DstuCoreShortWriteStream::$accepted = '';
        DstuCoreShortWriteStream::$limit = 33;
        if (!in_array('dstushort', stream_get_wrappers(), true)) {
            stream_wrapper_register('dstushort', DstuCoreShortWriteStream::class);
        }
        $out = fopen('dstushort://sink', 'wb');
        $writer = new DstuCoreSecretStreamEncryptor(dstu_core_secretstream_keygen(), $out);
        try {
            $writer->write(str_repeat('x', 20000));
            $this->fail('a short write must throw');
        } catch (DstuCoreException $e) {
            $this->assertStringContainsString('write to the output stream', $e->getMessage());
        }
        $this->assertSame(33, strlen(DstuCoreShortWriteStream::$accepted));
    }

    /** T-276 shape: one large write decrypts like many small writes (timing: D-235, release build). */
    public function testOneLargeWriteEqualsManySmallWrites(): void
    {
        $key = dstu_core_secretstream_keygen();
        $message = random_bytes(3 * DstuCoreSecretStreamEncryptor::CHUNK_BYTES + 1234);
        $big = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $big, fn($w) => $w->write($message));
        $small = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $small, function ($w) use ($message) {
            foreach (str_split($message, 1000) as $piece) {
                $w->write($piece);
            }
        });
        foreach ([$big, $small] as $file) {
            rewind($file);
            $this->assertSame($message, DstuCoreSecretStreamDecryptor::withStream($key, $file, fn($r) => $r->readAll()));
        }
    }

    /** T-314: a read error is reported as one, not as truncation, at the prefix and mid-stream. */
    public function testAFailingSourceIsAReadErrorNotTruncation(): void
    {
        $key = dstu_core_secretstream_keygen();
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write(str_repeat('A', 3 * DstuCoreSecretStreamEncryptor::CHUNK_BYTES)));
        rewind($out);
        DstuCoreFailingReadStream::$data = stream_get_contents($out);
        if (!in_array('dstufailread', stream_get_wrappers(), true)) {
            stream_wrapper_register('dstufailread', DstuCoreFailingReadStream::class);
        }
        $opens = [
            fn($in) => DstuCoreSecretStreamDecryptor::withStream($key, $in, fn($r) => $r->readAll()),
            fn($in) => DstuCoreSecretStreamDecryptor::forBox(dstu_core_box_keygen(), $in),
        ];
        foreach ([[0, 0], [0, 10], [0, intdiv(strlen(DstuCoreFailingReadStream::$data), 2)], [1, 0]] as [$open, $limit]) {
            DstuCoreFailingReadStream::$limit = $limit;
            $in = fopen('dstufailread://source', 'rb');
            try {
                $opens[$open]($in);
                $this->fail('a failing source must throw');
            } catch (DstuCoreException $e) {
                $this->assertStringContainsString('read from the input stream failed', $e->getMessage());
            } finally {
                fclose($in);
            }
        }
    }

    /** T-284: a stream with trailing data never yields its Final chunk. */
    public function testTrailingDataNeverYieldsTheFinalChunk(): void
    {
        $key = dstu_core_secretstream_keygen();
        $full = str_repeat('A', DstuCoreSecretStreamEncryptor::CHUNK_BYTES);
        $out = self::memoryStream();
        DstuCoreSecretStreamEncryptor::withStream($key, $out, fn($w) => $w->write($full . 'last'));
        rewind($out);
        $in = self::memoryStream(stream_get_contents($out) . 'x');
        $seen = [];
        try {
            foreach (new DstuCoreSecretStreamDecryptor($key, $in) as $chunk) {
                $seen[] = $chunk;
            }
            $this->fail('trailing data must be rejected');
        } catch (DstuCoreException $e) {
            $this->assertStringContainsString('trailing data', $e->getMessage());
        }
        $this->assertSame([$full], $seen);
    }
}

/** A stream wrapper that accepts the first $limit bytes, then refuses every write (T-274). */
final class DstuCoreShortWriteStream
{
    public static string $accepted = '';
    public static int $limit = 0;
    /** @var resource|null */
    public $context;

    public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
    {
        return true;
    }

    public function stream_write(string $data): int
    {
        $room = self::$limit - strlen(self::$accepted);
        if ($room <= 0) {
            return 0;
        }
        $taken = substr($data, 0, $room);
        self::$accepted .= $taken;

        return strlen($taken);
    }
}

/** A stream wrapper that serves the first $limit bytes of $data, then fails every read (T-314). */
final class DstuCoreFailingReadStream
{
    public static string $data = '';
    public static int $limit = 0;
    /** @var resource|null */
    public $context;
    private int $pos = 0;

    public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
    {
        return true;
    }

    public function stream_read(int $count): string|false
    {
        $room = self::$limit - $this->pos;
        if ($room <= 0) {
            return false;
        }
        $piece = substr(self::$data, $this->pos, min($count, $room));
        $this->pos += strlen($piece);

        return $piece;
    }

    public function stream_eof(): bool
    {
        return false;
    }
}
