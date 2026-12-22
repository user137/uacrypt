<?php

declare(strict_types=1);

/**
 * crypto_secretstream: encrypt/decrypt a file incrementally, chunk by chunk, via the idiomatic
 * DstuCoreSecretStreamEncryptor/Decryptor wrapper (docs/DECISIONS.md D-118/D-143). The wire format
 * matches `uacrypt encrypt`/`decrypt` exactly - a file this writes is decryptable by the
 * `uacrypt` CLI and vice versa. Neither the plaintext nor the encrypted file is ever whole in
 * memory.
 *
 * Run: php -d extension=<path to dstu_core_php.dll/.so> examples/secretstream-file.php
 */

require __DIR__ . '/../lib/DstuCoreSecretStream.php';

$key = dstu_core_secretstream_keygen();

$tmpDir = sys_get_temp_dir() . '/dstu_core_php_example_' . bin2hex(random_bytes(8));
mkdir($tmpDir);

try {
    $plainPath = "{$tmpDir}/message.txt";
    $encryptedPath = "{$tmpDir}/message.enc";
    $decryptedPath = "{$tmpDir}/message.dec";

    $out = fopen($plainPath, 'wb');
    for ($i = 0; $i < 1000; $i++) {
        fwrite($out, "a message spread across more than one 8 KiB chunk\n");
    }
    fclose($out);

    $in = fopen($plainPath, 'rb');
    $out = fopen($encryptedPath, 'wb');
    DstuCoreSecretStreamEncryptor::withStream($key, $out, function ($w) use ($in) {
        while (!feof($in)) {
            $w->write(fread($in, 64 * 1024));
        }
    });
    fclose($in);
    fclose($out);

    // A cut or damaged file shows only when its bad chunk is reached: use the plaintext only after
    // withStream returns.
    $in = fopen($encryptedPath, 'rb');
    $out = fopen($decryptedPath, 'wb');
    DstuCoreSecretStreamDecryptor::withStream($key, $in, function ($r) use ($out) {
        foreach ($r as $chunk) {
            if (fwrite($out, $chunk) !== strlen($chunk)) {
                throw new RuntimeException('cannot write the whole file');
            }
        }
    });
    fclose($in);
    fclose($out);

    if (hash_file('sha256', $plainPath) !== hash_file('sha256', $decryptedPath)) {
        throw new RuntimeException('round trip failed');
    }

    printf(
        "%d bytes -> %d bytes on disk, round-tripped OK\n",
        filesize($plainPath),
        filesize($encryptedPath),
    );
} finally {
    array_map('unlink', glob("{$tmpDir}/*"));
    rmdir($tmpDir);
}
