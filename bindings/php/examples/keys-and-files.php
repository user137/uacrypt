<?php

declare(strict_types=1);

/**
 * Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
 * key, sign a large file. No file is ever whole in memory, and `uacrypt` can use every file made
 * here.
 *
 * Run: php -d extension=<path to dstu_core_php.dll/.so> examples/keys-and-files.php [an empty
 * directory to leave the files in]
 */

require __DIR__ . '/../lib/DstuCoreSecretStream.php';

const BUFFER_BYTES = 64 * 1024;

/** @return resource */
function openFile(string $path, string $mode)
{
    $file = fopen($path, $mode);
    if ($file === false) {
        throw new RuntimeException("cannot open {$path}");
    }

    return $file;
}

/** @param resource $file */
function writeAll($file, string $data): void
{
    if (fwrite($file, $data) !== strlen($data)) {
        throw new RuntimeException('cannot write the whole file');
    }
}

/** @param resource $file */
function closeFile($file): void
{
    if (!fclose($file)) {
        throw new RuntimeException('cannot write the whole file');
    }
}

/**
 * Mode x never replaces a file that is already there. Only the owner can read the new one; on
 * Windows the mask does nothing, and the rights come from the folder.
 *
 * @return resource
 */
function createPrivate(string $path)
{
    $mask = umask(0077);
    try {
        return openFile($path, 'xb');
    } finally {
        umask($mask);
    }
}

function saveKey(string $path, string $kind, string $key): void
{
    $file = createPrivate($path);
    writeAll($file, dstu_core_key_line_encode($kind, $key));
    closeFile($file);
}

function loadKey(string $path, string $kind): string
{
    $line = file_get_contents($path);
    if ($line === false) {
        throw new RuntimeException("cannot read {$path}");
    }

    // Refuses a damaged file and a key of another kind.
    return dstu_core_key_line_decode($kind, $line);
}

/** @return Generator<string> */
function partsOf(string $path): Generator
{
    $file = openFile($path, 'rb');
    try {
        while (!feof($file)) {
            $part = fread($file, BUFFER_BYTES);
            if ($part === false) {
                throw new RuntimeException("cannot read {$path}");
            }
            yield $part;
        }
    } finally {
        fclose($file);
    }
}

function copyInto(DstuCoreSecretStreamEncryptor $encryptor, string $source): void
{
    foreach (partsOf($source) as $part) {
        $encryptor->write($part);
    }
    // Writes the last chunk: without it nobody can decrypt the file.
    $encryptor->close();
}

/**
 * A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its real
 * name after the last chunk is checked.
 */
function saveDecrypted(DstuCoreSecretStreamDecryptor $decryptor, string $target): void
{
    $part = "{$target}.part";
    $out = createPrivate($part);
    try {
        foreach ($decryptor as $chunk) {
            writeAll($out, $chunk);
        }
        closeFile($out);
        if (!rename($part, $target)) {
            throw new RuntimeException("cannot rename {$part}");
        }
    } finally {
        if (is_resource($out)) {
            fclose($out);
        }
        if (is_file($part)) {
            unlink($part);
        }
    }
}

function keyInAFile(string $dir, string $report): void
{
    saveKey("{$dir}/symmetric.key", 'symmetric', dstu_core_secretstream_keygen());

    $key = loadKey("{$dir}/symmetric.key", 'symmetric');
    $out = openFile("{$dir}/report.enc", 'wb');
    copyInto(new DstuCoreSecretStreamEncryptor($key, $out), $report);
    closeFile($out);
    echo "saved a key, loaded it and encrypted a file with it\n";
}

function passphrase(string $dir, string $report): void
{
    // Each side runs Argon2id once: about a second and 256 MiB of memory.
    $secret = 'correct horse battery staple';
    $out = openFile("{$dir}/report.pass", 'wb');
    copyInto(DstuCoreSecretStreamEncryptor::forPassphrase($secret, $out), $report);
    closeFile($out);

    $in = openFile("{$dir}/report.pass", 'rb');
    saveDecrypted(DstuCoreSecretStreamDecryptor::forPassphrase($secret, $in), "{$dir}/report.from-pass");
    fclose($in);
    echo "encrypted and decrypted a file with a passphrase\n";
}

function toAPublicKey(string $dir, string $report): void
{
    $generated = dstu_core_box384_keygen();
    saveKey("{$dir}/box-secret.key", 'box384-secret', $generated);
    saveKey("{$dir}/box-public.key", 'box384-public', dstu_core_box384_public_key($generated));

    // The sender needs the public key only.
    $publicKey = loadKey("{$dir}/box-public.key", 'box384-public');
    $out = openFile("{$dir}/report.box", 'wb');
    copyInto(DstuCoreSecretStreamEncryptor::forBox384($publicKey, $out), $report);
    closeFile($out);

    $secretKey = loadKey("{$dir}/box-secret.key", 'box384-secret');
    $in = openFile("{$dir}/report.box", 'rb');
    saveDecrypted(DstuCoreSecretStreamDecryptor::forBox384($secretKey, $in), "{$dir}/report.from-box");
    fclose($in);
    echo "encrypted a file to a public key and decrypted it with the secret key\n";
}

function hashFile(string $path): string
{
    $hasher = new DstuCoreKupyna256Hasher();
    foreach (partsOf($path) as $part) {
        $hasher->update($part);
    }

    return $hasher->finalize();
}

function signALargeFile(string $dir, string $report): void
{
    $signingKey = dstu_core_sign257_keygen();
    $verifyingKey = dstu_core_sign257_verifying_key($signingKey);
    saveKey("{$dir}/sign-secret.key", 'sign257-secret', $signingKey);
    saveKey("{$dir}/sign-public.key", 'sign257-public', $verifyingKey);

    $signature = dstu_core_sign257_digest($signingKey, hashFile($report));
    $out = openFile("{$dir}/report.sig", 'wb');
    writeAll($out, $signature);
    closeFile($out);

    if (!dstu_core_sign257_verify_digest($verifyingKey, hashFile($report), $signature)) {
        throw new RuntimeException('the signature does not match the file');
    }
    echo "hashed a file in parts, signed the hash and verified the signature\n";
}

function run(string $dir): void
{
    $report = "{$dir}/report.bin";
    $out = openFile($report, 'wb');
    for ($number = 0; $number <= 20000; $number++) {
        writeAll($out, sprintf("line %05d of a report\n", $number));
    }
    closeFile($out);

    keyInAFile($dir, $report);
    passphrase($dir, $report);
    toAPublicKey($dir, $report);
    signALargeFile($dir, $report);
}

if (isset($argv[1])) {
    run($argv[1]);
} else {
    $tmpDir = sys_get_temp_dir() . '/dstu_core_php_example_' . bin2hex(random_bytes(8));
    mkdir($tmpDir, 0700);
    try {
        run($tmpDir);
    } finally {
        array_map('unlink', glob("{$tmpDir}/*"));
        rmdir($tmpDir);
    }
}
