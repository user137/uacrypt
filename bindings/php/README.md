# dstu-core (PHP bindings)

**Provisional — not published to PECL/Packagist, not independently audited.** See the root
project's `docs/SECURITY.md` and `docs/DECISIONS.md` for the full threat model and
per-construction status. This binding wraps the full `dstu_core::crypto_*` surface
(`docs/bindings-strategy.md` T-159) — build from source and load the compiled extension
directly, as shown below. PHP has no wheel/npm-pack/gem equivalent for a native extension
(Composer never manages compiled binaries; PECL needs its own separate publish pipeline, out of
scope for a provisional binding) — see `docs/DECISIONS.md` D-144 for the full reasoning.

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `dstu_core_key_line_encode` and `dstu_core_key_line_decode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

## Building (from source)

```sh
cargo build --release
```

This produces `target/release/dstu_core_php.dll` (Windows) or `target/release/
libdstu_core_php.so` (Linux; macOS produces `.dylib`, renamed to `.so` to match PHP's own
loader convention — see D-145). Load it either ad hoc:

```sh
php -d extension=/path/to/dstu_core_php.dll -r 'var_dump(dstu_core_self_test());'
```

or permanently via `php.ini`:

```ini
extension = /path/to/dstu_core_php.dll
```

**`ext-php-rs` needs PHP 8.1+ (built from a real `windows.php.net` release on Windows
specifically — not manually), Clang 5.0+ for `bindgen`, and on Windows, nightly Rust** (some PHP
internal functions use the `vectorcall` calling convention, a nightly-only unstable Rust feature)
**plus the MSVC host toolchain** (PHP's own Windows builds are MSVC — this repo's own
`bindings/php/.cargo/config.toml` already configures `rust-lld` as the linker to avoid an
MSVC-linker-version mismatch, and a machine-local `rustup override set
nightly-x86_64-pc-windows-msvc --path bindings/php` is needed the first time). On Windows,
`ext-php-rs`'s own build script downloads a matching PHP devel pack from `windows.php.net`
automatically at build time — no manual devel-pack management needed, just a real `php.exe` on
`PATH`.

This crate is its own Cargo workspace (`docs/DECISIONS.md` D-119), separate from the repo root —
build/test it from inside this directory, not from the repo root. It depends on this repo's own
`crates/dstu-core` by relative path, so it cannot build standalone outside this repo.

## Usage

Every function below is a flat, global, `dstu_core_`-prefixed function (no namespace or class,
except for the few stateful classes listed below) — matching the naming convention PHP's own
bundled `ext-sodium` extension already uses (`sodium_crypto_secretbox`, `SodiumException`), the
closest same-domain, same-runtime precedent (`docs/DECISIONS.md` D-142). Every byte
parameter/return (keys, ciphertexts, tags, hashes) is a real PHP binary string, not
UTF-8-validated. See `examples/` for complete, runnable scripts, and `tests/` for the full
correctness/rejection/misuse suite each one is verified against (D-64/D-65).

```php
<?php
$key = dstu_core_secretbox_keygen();
$sealed = dstu_core_secretbox_seal($key, 'a message worth protecting');
assert(dstu_core_secretbox_open($key, $sealed) === 'a message worth protecting');
```

| Module | Functions/classes | Notes |
|---|---|---|
| `crypto_secretbox` | `dstu_core_secretbox_keygen`, `_seal`, `_open` | Single-message authenticated encryption. `examples/secretbox.php`. |
| `crypto_box` | `dstu_core_box_keygen`, `_public_key`, `_seal`, `_open`, `DstuCoreSecretStreamEncryptor::forBox`, `DstuCoreSecretStreamDecryptor::forBox` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `_seal`/`_open` hold the whole message in memory; the `forBox` writer/reader write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples/box.php`. |
| `crypto_box384` | `dstu_core_box384_keygen`, `_public_key`, `_seal`, `_open`, `DstuCoreSecretStreamEncryptor::forBox384`, `DstuCoreSecretStreamDecryptor::forBox384` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297). `examples/box384.php`. |
| `crypto_box512` | `dstu_core_box512_keygen`, `_public_key`, `_seal`, `_open`, `DstuCoreSecretStreamEncryptor::forBox512`, `DstuCoreSecretStreamDecryptor::forBox512` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204). `examples/box512.php`. |
| `crypto_secretstream` | `dstu_core_secretstream_keygen`, `DstuCoreSecretStreamPushState`, `DstuCoreSecretStreamPullState`, `DstuCoreSecretStreamEncryptor`, `DstuCoreSecretStreamDecryptor` | Chunked streaming AEAD. The encryptor/decryptor (`lib/DstuCoreSecretStream.php`, plain PHP over a `resource`, the decryptor implementing `Iterator`) wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118/D-143). `examples/secretstream-file.php`. The codec under them, `DstuCoreSecretStreamFileEncryptor`/`DstuCoreSecretStreamFileDecryptor` (`prefix`, `seal_chunk`, `seal_final`; `next_len`, `feed`, `finish`), is public for your own I/O (T-335). |
| `crypto_sign` | `dstu_core_sign_keygen`, `_verifying_key`, `_message`, `_verify`, `_digest`, `_verify_digest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples/sign.php`. |
| `crypto_sign257` | `dstu_core_sign257_keygen`, `_verifying_key`, `_message`, `_verify`, `_digest`, `_verify_digest` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). `examples/sign257.php`. |
| `crypto_sign431` | `dstu_core_sign431_keygen`, `_verifying_key`, `_message`, `_verify`, `_digest`, `_verify_digest` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. `examples/sign431.php`. |
| `key_line` | `dstu_core_key_line_encode`, `dstu_core_key_line_decode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples/keys-and-files.php`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `crypto_pwhash` | `dstu_core_pwhash_hash_password`, `_verify_password`, `_derive_key`, `DSTU_CORE_PWHASH_INTERACTIVE`/`_MODERATE`/`_SENSITIVE`, `DstuCoreSecretStreamEncryptor::forPassphrase`, `DstuCoreSecretStreamDecryptor::forPassphrase` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `dstu_core_pwhash_derive_key` equals libsodium's `crypto_pwhash`. The `forPassphrase` writer/reader write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once. `examples/password-hashing.php`. |
| `crypto_auth` | `dstu_core_auth_keygen`, `dstu_core_auth`, `_auth_verify` | Keyed message authentication (Kupyna-KMAC). `examples/misc.php`. |
| `crypto_kdf` | `dstu_core_kdf_keygen`, `_derive_subkey` | Deterministic subkey derivation. `examples/misc.php`. |
| `crypto_generichash` | `dstu_core_generichash_hash256`, `_hash384`, `_hash512`, `DstuCoreKupyna256Hasher`, `DstuCoreKupyna384Hasher`, `DstuCoreKupyna512Hasher` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples/misc.php`. |
| `crypto_stream` | `dstu_core_stream_keygen`, `_encrypt`, `_decrypt` | Strumok-256 keystream — **unauthenticated**, `_decrypt` never fails on tampered input. `examples/misc.php`. |
| `randombytes` | `dstu_core_randombytes_buf` | CSPRNG-backed random bytes. `examples/misc.php`. |
| — | `dstu_core_self_test`, `DstuCoreException`, `\ValueError` | Runtime KAT self-check (T-161); `DstuCoreException` is the one exception class every crypto-operation failure throws (PHP's own built-in `\ValueError` covers caller-input mistakes like a wrong-length key instead). |

**Sizes and old names.** Every key, tag, header and overhead size is a `DSTU_CORE_*` constant named as
in the shared [API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)
(`DSTU_CORE_SECRETBOX_KEY_BYTES`, `DSTU_CORE_BOX_PUBLIC_KEY_BYTES`, `DSTU_CORE_PWHASH_SALT_BYTES`, ...).
A finalized hasher, and a secretstream state or stream-file codec past its `Final` chunk, throws
`\ValueError` on further use. The names from before the spec
(`dstu_core_generichash_kupyna256`/`_kupyna512`, `DSTU_CORE_PWHASH_SALTBYTES`,
`DstuCoreSecretStreamWriter`/`Reader`) are gone since 0.7.0.

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: the six `dstu_core_sign_*` functions raise `E_DEPRECATED` on every call. Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `DSTU_CORE_SIGN_CLASSICAL_SECURITY_BITS`, `DSTU_CORE_SIGN257_…`, `DSTU_CORE_SIGN431_…`, `DSTU_CORE_BOX_…`, `DSTU_CORE_BOX384_…` and `DSTU_CORE_BOX512_CLASSICAL_SECURITY_BITS` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
curl -sL https://phar.phpunit.de/phpunit-11.phar -o phpunit.phar
cargo build -p uacrypt --release   # from the repo root, for tests/SecretstreamTest.php's real CLI interop
cargo build
php -d extension=target/debug/dstu_core_php.dll phpunit.phar
```

`cargo xtask php` (from the repo root) runs this whole sequence in one command.

## Static analysis

```sh
curl -sL https://github.com/phpstan/phpstan/releases/latest/download/phpstan.phar -o phpstan.phar
php phpstan.phar analyse --no-progress --memory-limit=512M
```

PHPStan, phar-based like `phpunit.phar` above (no Composer, D-144) - doesn't need the compiled
extension loaded, since `phpstan-stubs/dstu_core.stub.php` (`phpstan.neon`'s `bootstrapFiles`, T-208)
declares this extension's own `dstu_core_*` functions/classes for it. A real required CI step, and
part of `cargo xtask php`. Keep the stub file in sync by hand whenever `src/*.rs` gains/changes a
`#[php_function]`/`#[php_class]` - there is no automated generator for this.

Formatting is checked by PHP CS Fixer (`@PER-CS`, `.php-cs-fixer.dist.php`, T-336), pinned:

```sh
curl -sL https://github.com/PHP-CS-Fixer/PHP-CS-Fixer/releases/download/v3.95.31/php-cs-fixer.phar -o php-cs-fixer.phar
php php-cs-fixer.phar check   # `fix` applies it
```
