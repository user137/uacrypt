# Changelog

All notable changes to this project are documented in this file. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.10.0] - 2026-12-23

- The Python, Node.js and Ruby packages are 0.7.0, built on `dstu-core` 0.10.0.

### Added

- `dstu_core::crypto_pwhash::passphrase_file::open_stream(header, passphrase)`: opens a
  passphrase file in one call, checking the passphrase before the header.
- A program can read and write the key files of `uacrypt`: `dstu_core::key_line`,
  `dstu_key_line_encode` and `dstu_key_line_decode` in the C ABI, `key_line_encode` and
  `key_line_decode` (in each language's own naming) in all eight bindings. The caller names the kind it
  expects, and a damaged line or a key of another kind is refused. The file format is the same.
- Python: wheels for Linux on ARM64 and for Alpine (x86-64 and ARM64), and a source package for every
  other platform. `pip install dstu-core` failed there.
- DSTU 4145 signatures on the `m=431` curve, about 192-bit security: `dstu_core::crypto_sign431`,
  `dstu_sign431_*` in the C ABI, `sign431_*` (in each language's own naming) in all eight bindings,
  and `uacrypt sign-keygen431`. The message digest is Kupyna-384, so `sign_digest` takes 48 bytes;
  keys are 54 bytes secret, 108 public, signatures 108. `sign-keygen` still makes `m=257` keys,
  the curve Diia's tools verify; they do not verify `m=431` signatures.
- Kupyna-384 as a one-shot and streaming hash: `dstu_core::crypto_generichash::Kupyna384` and
  `Kupyna384Hasher`, `dstu_generichash_384` and `dstu_kupyna384_hasher_*` in the C ABI,
  `generichash_hash384` and `Kupyna384Hasher` (in each language's own naming) in all eight
  bindings. It is the digest `sign431`'s `sign_digest` and `verify_digest` take, so a large file
  can be hashed in chunks and then signed.

### Fixed

- Kalyna CTR, GCM and CCM: the block counter covers the low half of the block, as DSTU 7624:2014
  §7.2, §12.3 and §13.3 say. It carried across the whole block in CTR and CCM, and stopped at 64 bits
  in GCM with a 256- or 512-bit block. Output changes only for a message whose counter crosses that
  boundary: about 1 in 2^56 for an 8 KiB chunk of an encrypted file, 1 in 2^52 for 64 KiB of CTR with a
  128-bit block.
- `dstu_core::hazmat::dstu9041`, all three sizes: `decrypt` refuses a hash identifier other than
  Kupyna's and a message with a bit set above its stated length, as DSTU 9041:2020 clause 12, steps 10
  and 17, says; `encrypt` refuses such a message too. Only messages whose length is not a whole number
  of bytes are affected: `crypto_box*` and everything built on it always seals whole bytes.
- Node.js: `randombytesBuf`, `kdfDeriveSubkey`, the password-hash strength and the secretstream tag
  take a whole number in range or fail with `code: 'ERR_DSTU_ARGUMENT'`. Before, `NaN` became 0, a
  fraction was dropped and a large size wrapped around, so a mistake gave another subkey, the weakest
  strength or a shorter buffer without an error. `subkeyId` goes up to `Number.MAX_SAFE_INTEGER`.
- Java: `SecretStreamPullState.pull` refuses a `tagByte` outside 0 to 255 instead of keeping its low
  8 bits.
- .NET: the native library is loaded only from the package, the application and the system
  directories, never from the current directory or `PATH`.
- Python, Ruby, PHP, Node.js, Java: a random-bytes size no buffer can have is an ordinary argument
  error. It was a panic, or in Ruby and PHP the end of the process.
- `uacrypt` names a file it cannot use: `decrypt` on a ZIP-based file (`.asice`, `.docx`) or a `.p7s`,
  `verify` on a KEP signature and `sign` with a KEP key file no longer blame a passphrase, an old
  version or a missing `key-import`. An unquoted file name with a lone `-` gets the quotes hint.
- Node.js: a box or passphrase stream cut inside its prefix fails with `code: 'ERR_DSTU_CRYPTO'`, like
  every other failed check; it had no `code`.
- Go, C++: a key, hasher or stream state used after `Close` (Go) or after being moved from (C++) is
  refused with an `ArgumentError`. Go methods that return no error, such as `Bytes`, `Sign` and
  `Compute`, panic with it. Before, such a call returned a zeroed buffer and no error.
- Go, .NET: writing to a secretstream writer after `Close`/`Dispose` is refused instead of dropped.
- Ruby, PHP: writing to a secretstream writer after `close` raises the argument error of the shared API
  (`ArgumentError`, `ValueError`), as every other misuse does. It was `IOError` in Ruby and
  `DstuCoreException` in PHP.
- Python, Ruby, PHP: a password-hash strength, a secretstream tag, a size or a subkey id out of range is
  the same argument error, not `OverflowError`, `RangeError` or `TypeError`. Ruby also refuses a
  `Float`: it dropped the fraction, so a strength of `0.5` was the weakest preset.
- C++: `RandomBytes` with a length no vector can have throws `ArgumentError`, not a standard library
  exception.

### Removed

- The binding names the shared API spec replaced in 0.9.0 (bindings 0.6.0), deprecated for one
  release (`docs/api-spec.md`). Use the new names:
  - Python: `selftest`, `kupyna256`/`kupyna512`, `PWHASH_SALTBYTES`, and the `Box*`/`Passphrase*`
    `Encryptor`/`Decryptor` classes (use `self_test`, `generichash_hash256`/`512`,
    `PWHASH_SALT_BYTES`, `SecretStreamEncryptor.for_box` and the other factories).
  - Node.js: `kupyna256`/`kupyna512`, `PWHASH_SALTBYTES`, and the `Box*`/`Passphrase*`
    `Encryptor`/`Decryptor` classes (use `generichashHash256`/`512`, `PWHASH_SALT_BYTES`,
    `SecretStreamEncryptor.forBox` and the other factories).
  - Ruby: `kupyna256`/`kupyna512`, `PWHASH_SALTBYTES`, `SECRETSTREAM_AUTH_TAG_BYTES`,
    `SecretStreamWriter`/`Reader`, and the `Box*`/`Passphrase*` `Writer`/`Reader` classes.
  - PHP: `dstu_core_generichash_kupyna256`/`512`, `DSTU_CORE_PWHASH_SALTBYTES`,
    `DstuCoreSecretStreamWriter`/`Reader`.
  - Go: `Selftest`. C++: `Selftest()`, `Box*SecretKey::Public()`, `SigningKey*::Verifying()`.

### Changed

- **Breaking:** a DSTU 4145 signature is `s || r`, the order of the standard's §5.10; it was `r || s`. This
  covers all three curves, `uacrypt sign`/`verify`, the C ABI and all eight bindings. The length is the
  same, so a signature made by an earlier version fails as invalid: swap its two halves, or sign again.
- **Breaking:** DSTU 4145 signs only a non-empty message, as the standard's §12 and §13 say. `sign` of an
  empty one fails with an argument error, and `verify` returns false. In Rust, `sign` of `crypto_sign*` returns
  `Result<Signature, EmptyMessage>`; in C, `dstu_sign`, `dstu_sign257` and `dstu_sign431` return a
  `DstuStatus`, and C code must check it: on an error `sig_out` is not written; in Go, `Sign` returns an error as well. `uacrypt sign` refuses an empty input.
  `sign_digest` gets only the hash and cannot see this: a caller that hashes the message itself checks it.
- **Breaking (C ABI):** `dstu_sign_digest`, `dstu_sign257_digest` and `dstu_sign431_digest` return a
  `DstuStatus` too: `DSTU_ERR_NULL_POINTER` or `DSTU_ERR_INVALID_ARGUMENT` (overlap), where they used to
  return without signing and without saying so. So do `dstu_auth`, `dstu_kdf_derive_subkey`,
  `dstu_generichash_256`/`_384`/`_512`, `dstu_kupyna*_hasher_update` (`DSTU_ERR_FINALIZED` after the
  finalize) and every function that copies a key out (`dstu_*_bytes`). Only `dstu_*_free` and
  `dstu_memzero` still return nothing.
- C ABI: GCC, Clang and C++17 now warn when a program ignores the result of a function that returns a
  `DstuStatus`, or of a signature or password `verify` (`DSTU_MUST_USE` in the header). A build with `-Werror`
  stops there: read the result; a `(void)` cast does not silence GCC. MSVC has no such warning for plain C,
  so check your calls there by hand.
- `uacrypt box-keygen` makes an E384/1 (`l(p)=384`, about 192-bit) key, at the level NSA's CNSA
  suite set with P-384; up to 0.9.0 it made an E256/1 key. **Upgrade note:** a script that needs
  an E256/1 key calls the new `box-keygen256`. Existing keys of every curve keep working:
  `box-pubkey`, `box-seal` and `box-open` read the curve from the key. The library is unchanged:
  `crypto_box` is still E256/1, and new code should use `crypto_box384`.
- When one call breaks more than one rule, the error is picked in the order argument, then state,
  then crypto, in the core and all eight bindings (`docs/api-spec.md`). In the core,
  `PushState::push`, `PullState::pull` and the stream-file codec's `seal_final` and `finish`
  now report a wrong length as `InvalidLength` even after the stream finished, where they used
  to report `StreamFinalized`/`Finished` (`feed` is unchanged: its length is `next_len()`, which
  the state sets); an empty passphrase is reported before a
  malformed passphrase-file header.
- **Breaking (Rust):** `to_bytes` of `crypto_sign*::SigningKey` and `crypto_box*::SecretKey` returns
  `Zeroizing<[u8; N]>`, wiped on drop, instead of a plain array. It derefs to the array; the type is
  re-exported as `dstu_core::Zeroizing`. In `hazmat::dstu4145`, `sign`, `Scalar::multiply` and
  `Scalar`'s `+` take references.
- Signing and `crypto_box` wipe more of their secret temporaries: products with the signing key, the
  nonce reduction, and the scalar-multiplication state. The C ABI and all bindings wipe their own
  fixed-size copies of secret keys.
- .NET, Go and C++: a finished secretstream state or stream-file codec, or one that failed
  earlier, says so; the message used to name only a consumed `Final` chunk.

## [0.9.0] - 2026-12-09

- The Python, Node.js and Ruby packages are 0.6.0, built on `dstu-core` 0.9.0.

### Added

- **Every curve-based module states its classical security level** (T-334, `docs/DECISIONS.md`
  D-275): `CLASSICAL_SECURITY_BITS` in `crypto_sign` (80), `crypto_sign257` (128), `crypto_box`
  (128), `crypto_box384` (192) and `crypto_box512` (256), `DSTU_*_CLASSICAL_SECURITY_BITS` in the C
  ABI, and the same constants in all eight bindings, so an application can refuse anything below
  its own minimum.
- **One API across the eight bindings** (T-335, `docs/api-spec.md`, D-276): a shared spec
  (`crates/dstu-core/tests/vectors/api/`) lists every operation and size constant with its name in
  each binding, plus 111 behavior cases every binding's tests run. To meet it, the bindings that
  lacked them gained `sign_digest`/`verify_digest` for both curves, the public chunk session
  (`SecretStreamPushState`/`SecretStreamPullState`) and the public stream-file codec
  (`SecretStreamFileEncryptor`/`SecretStreamFileDecryptor`), and every size constant under one
  name. Node.js errors now carry a `code`: `ERR_DSTU_ARGUMENT`, `ERR_DSTU_CRYPTO` or
  `ERR_DSTU_STATE`.
- **The Python package ships type hints** (T-336): `py.typed` and a stub for the compiled module,
  whose names and signatures `mypy.stubtest` checks against it, so `mypy`/`pyright` see real
  signatures instead of `Any`.

### Deprecated

- **`crypto_sign` (DSTU 4145 `m=163`, about 80-bit security)** in the library and every binding:
  Rust `#[deprecated]`, Python `DeprecationWarning`, Node.js `@deprecated` typings, Ruby
  `:deprecated` warnings, PHP `E_DEPRECATED`, Java `@Deprecated`, .NET `[Obsolete]`, Go
  `Deprecated:`, C++ `[[deprecated]]`. It keeps working; use `crypto_sign257` for new keys.
- **Binding names the API spec replaced** (T-335), removed in the next release: the one-shot
  hash `kupyna256`/`kupyna512` (now `generichash_hash256`/`512` in each language's casing), the
  per-source stream classes (`BoxEncryptor`, Ruby's `BoxWriter`, PHP's
  `DstuCoreSecretStreamWriter`, ...; now `SecretStreamEncryptor.for_box` and siblings), Python's
  `selftest`, Go's `Selftest`, C++'s `Selftest`, `Public` and `Verifying`, and a few old constant
  names (`PWHASH_SALTBYTES`, ...). The full list is `deprecated_aliases` in
  `crates/dstu-core/tests/vectors/api/operations.json`.

### Fixed

- **Node.js: TypeScript sees the package's types.** `package.json` named no typings file, so
  TypeScript found none; `js/index.d.ts` now covers every export, the stream classes included.

### Changed

- **Bindings: a few errors changed class** (T-335, D-276). A secretstream state used after its
  `Final` chunk is now an `ArgumentError` in Go and C++ (was `CryptoError`); PHP's hasher used
  after `finalize` throws `ValueError` (was `DstuCoreException`). Java and .NET renamed `Selftest`
  to `SelfTest` with no old name kept: names differing only by case cannot coexist there.
  The chunk session and the stream-file codec now report a wrong-length argument (an auth tag
  that is not 16 bytes, a `feed` of other than `next_len` bytes) as the argument error and a call
  after the `Final` chunk as the state error in every binding; before, the five Rust-linked
  bindings raised their crypto error for both. An empty passphrase is the argument error in every
  binding too (it was the crypto error in Python, Node.js, Ruby, PHP and Java).
- Docs: a step-by-step guide for non-programmers, in English and Ukrainian
  (`docs/getting-started.md`, `docs/getting-started-uk.md`), linked first from the README.
  `docs/CLI.md` gains an "Installing" section, puts the everyday commands first and moves version
  history to "Upgrading from older versions". The crates.io, PyPI, npm and RubyGems READMEs name
  all five standards, the supported platforms and the current API (the npm example now uses
  `require('dstu-core')`).
- `uacrypt --help` and `uacrypt man` name all five standards.
- **Breaking - `uacrypt sign-keygen` makes an `m=257` key** (T-332, `docs/DECISIONS.md` D-274). The
  `m=163` curve gives only about 80-bit security: it moves to `sign-keygen163`, and generating an
  `m=163` key, or signing, verifying or deriving a verifying key with one, prints a warning to
  stderr (`key-import` stays silent). Existing `m=163` keys and
  signatures keep working. `sign-keygen257` still works, as another name for `sign-keygen`.
- Docs: `docs/SECURITY.md` "Elliptic-curve exposure" lists which modules rest on elliptic curves
  and what a break would cost each (T-333). The library, C ABI and binding docs mark `crypto_sign`
  (`m=163`) as legacy and point there.

## [0.8.2] - 2026-11-25

- The Python, Node.js and Ruby packages are 0.5.3, built on `dstu-core` 0.8.2. No code change from
  0.8.1: this release exists so the Node.js package reaches npm (`docs/DECISIONS.md` D-272) - 0.8.1
  published only its platform packages, not `dstu-core` itself, which stayed at the unloadable
  0.5.1.

## [0.8.1] - 2026-11-24

- The Python, Node.js and Ruby packages are 0.5.2, built on `dstu-core` 0.8.1. No API change; the
  Node.js and Ruby packages now actually load (below).

### Fixed

- **Go binding on Windows links with Rust 1.100** (`docs/DECISIONS.md` D-266): the cgo link line
  adds `-lsynchronization`, needed by the Rust standard library's `WaitOnAddress` on
  `windows-gnu`.
- **Ruby: the precompiled gems load** (`docs/DECISIONS.md` D-268): the platform gems keep one
  extension per Ruby minor under `lib/dstu_core/<minor>/`, but `lib/dstu_core.rb` looked only
  in `lib/dstu_core/`, so `require "dstu_core"` failed; it now loads from there. The release now installs and
  loads each built gem on its own OS before pushing it. The Windows gem also failed with
  `127: The specified procedure could not be found` since 0.5.1 (D-271): it now links
  `WaitOnAddress`/`WakeByAddress*` from the right DLL and loads on Ruby 3.1-3.4.
- **Node.js: `require('dstu-core')` works** (`docs/DECISIONS.md` D-270): the published root
  package never contained napi's loader (`native/index.js`), so it failed on every OS. The release
  now packs, installs and loads the exact tarballs on each OS before publishing them, and ships
  the Windows addon in the root package, so Windows works without the npm-blocked platform package.

## [0.8.0] - 2026-10-24

### Added

- **`uacrypt completions bash|zsh|fish|powershell` and `uacrypt man`** (T-264,
  `docs/DECISIONS.md` D-257): a tab-completion script for each shell and the `uacrypt(1)` manual
  page, both generated from the table the argument parser uses, so they offer exactly the flags
  each command accepts. See `docs/CLI.md` "Shell completions and the man page".

### Changed

- **Breaking - the low-level commands moved under `uacrypt hazmat`** (T-317, `docs/DECISIONS.md`
  D-264): `kalyna-block`, `kalyna-ccm`, `kalyna-gcm`, `kalyna-gmac`, `kalyna-kw`, `kalyna-xts`,
  `kupyna-digest` and `strumok-crypt` are now `uacrypt hazmat <command>`, with the same flags and
  output. They have no misuse protection, so they left the everyday help and the top level of the shell
  completions (`uacrypt hazmat` lists them; the man page has its own section for them) and every run prints a
  one-line warning to stderr naming the command to use instead. The old names fail as a usage
  error (exit 2) that names the new form; scripts need the `hazmat` word added.
- The Python, Node.js and Ruby packages are 0.5.1: the same API, built on `dstu-core` 0.8.0, so
  they carry the fixes below.

### Removed

- **Breaking - reading the 0.4-0.6 `crypto_box` format** (T-310, `docs/DECISIONS.md` D-239
  addendum): `dstu-core`'s `crypto_box::open_v2_legacy`, `crypto_box512::open_v2_legacy` and
  both `LEGACY_FORMAT_VERSION` constants are gone, and `uacrypt box-open` refuses a format-2 file
  as an unsupported version, like every other `open` already did. To keep such data, open it
  with uacrypt 0.7.x (`box-open`) or dstu-core 0.7.x (`open_v2_legacy`) and seal it again.

### Fixed

- **`dstu-core` `small-tables`: no secret-dependent branch in the `GF(2^8)` multiply** (T-312,
  `docs/DECISIONS.md` D-259): `gf_mul`, which every Kalyna/Kupyna round and Strumok's `T` call in that profile,
  now reduces with masks instead of an `if` on the state byte's top bit. Shipped builds were
  already branchless there by the compiler's choice; `cargo xtask asm-check` now checks the
  `small-tables` build too, so a compiler change that brings the branch back fails CI.
- **`dstu-core`: three more key-derived copies wiped** (T-313, `docs/DECISIONS.md` D-260):
  Kupyna-KMAC's last compression block (`~K`), the Kalyna round-key rotation scratch, and
  Strumok's initial state and registers in `new`.
- **`dstu-core` `crypto_pwhash::hash_password`: out of memory is an error, not an abort**
  (T-315, `docs/DECISIONS.md` D-261): it reserves the Argon2 memory itself, as `derive_key`
  already did, and returns `PwHashError::OutOfMemory` (capi: `DSTU_ERR_OUT_OF_MEMORY`) when the
  preset's memory (1 GiB at `Sensitive`) cannot be allocated - where the allocator reports the
  failure; an overcommitting OS (Linux by default) may still kill the process later.
- The C++ and PHP stream readers reported a failed read of the input as a truncated stream,
  losing the I/O error (T-314, `docs/DECISIONS.md` D-262). They now throw "read from the input
  stream failed"; both already failed closed.

### Internal

- Strumok's ten constant tables are derived in full by unit tests (T-316, `docs/DECISIONS.md`
  D-263), retiring the "not transcription-verified in full" caveat.

## [0.7.0] - 2026-10-23

### Added

- **`dstu-core`: Kupyna-384** (T-254, `docs/DECISIONS.md` D-242): `hazmat::kupyna::Kupyna384` and
  `Kupyna384Hasher`, checked against DSTU 7564 annex Б and Bouncy Castle. `hazmat` only:
  `crypto_generichash` keeps Kupyna-256/512.
- **`dstu-core`: Kalyna-KW-p** (T-253, `docs/DECISIONS.md` D-243): `hazmat::kalyna_kw_p`, DSTU 7624
  key wrap with padding for messages that are not a multiple of the block, all five Kalyna sizes,
  checked against the standard's annex В.11. Unwrap refuses any padding the standard does not
  produce, with the same error as a bad checksum.
- **`dstu-core`: DSTU 9041 at `l(p)=384`** (T-297, `docs/DECISIONS.md` D-241/D-244):
  `hazmat::dstu9041::{fp384, curve384, message384, encryption384}` over the recommended curve
  E384/1. Its key-wrap step follows DSTU 7624; the standard's worked example Г.2 prints a different
  ciphertext, so the example's `C` is not accepted (everything before the key wrap matches it).
- **`dstu-core`: `crypto_box384`** (T-297, `docs/DECISIONS.md` D-245): public-key encryption over
  E384/1, the `crypto_box`/`crypto_box512` shape with 48-byte keys, format v3 only.
- **`uacrypt box-keygen384`** (T-297): a key for the `l(p)=384` curve; `box-pubkey`, `box-seal`
  and `box-open` take it like the other two curves. New key kinds `box384-secret`/`box384-public`.
- **C ABI:** `dstu_box384_*` (T-297), the `dstu_box512_*` set at l(p)=384:
  `DSTU_BOX384_SECRETKEY_BYTES`/`_PUBLICKEY_BYTES` (48), `DSTU_BOX384_OPEN_MIN_OVERHEAD` (231),
  `DSTU_BOX384_SEAL_STREAM_PREFIX_BYTES` (210), `DSTU_BOX384_OPEN_STREAM_PREFIX_BYTES` (177).
- **All 8 bindings** (T-297): `crypto_box384` with the same names as each binding's
  `crypto_box512` wrapper at 384 (for example Python `box384_seal`/`Box384Encryptor`, .NET
  `Box384SecretKey`/`ForBox384`, Go `Box384SecretKey`/`NewBox384EncryptWriter`), streaming
  included, tested against the shared `box/v3.json`.
- **`dstu-core`: streaming `crypto_box`/`crypto_box512`** (T-265, `docs/DECISIONS.md` D-239):
  `seal_stream`/`open_stream` hand out the stream-file codec's `FileEncryptor`/`FileDecryptor`,
  plus `sealed_len`, `SEAL_STREAM_PREFIX_BYTES`/`OPEN_STREAM_PREFIX_BYTES`, `FORMAT_VERSION`.
  `open_v2_legacy` reads the 0.4-0.6 format (used by `uacrypt box-open` only).
- **C ABI:** `dstu_box{,512}_seal_stream`/`_open_stream` (returning the codec handles),
  `dstu_box{,512}_sealed_len`, `DSTU_BOX{,512}_SEAL_STREAM_PREFIX_BYTES`/`_OPEN_STREAM_PREFIX_BYTES`.
- **`dstu-core`: the passphrase file in the core** (T-269, `docs/DECISIONS.md` D-240):
  `crypto_pwhash::passphrase_file` (`seal_stream`, `Header::parse`, `Header::open_stream`) writes
  and reads the files `uacrypt encrypt --passphrase` makes - same bytes as 0.5/0.6 (D-219). An
  empty passphrase is refused.
- **C ABI:** `dstu_pwhash_derive_key`, `dstu_passphrase_file_check_header`/`_seal_stream`/
  `_open_stream` (the codec handles again), statuses `DSTU_ERR_UNSUPPORTED_PARAMS` (18) and
  `DSTU_ERR_OUT_OF_MEMORY` (19), `DSTU_PWHASH_SALTBYTES`/`_KEYBYTES`,
  `DSTU_PASSPHRASE_FILE_*_BYTES`.
- **All 8 bindings** (T-269): `derive_key` (libsodium's `crypto_pwhash`, byte for byte), streaming
  `crypto_box`/`crypto_box512` and passphrase files through each binding's existing stream type
  (Python `BoxEncryptor`/`PassphraseDecryptor`, Node.js `stream.Transform` subclasses, Ruby
  `BoxWriter`/`PassphraseReader`, PHP/Java/.NET/C++ `forBox`/`forPassphrase` factories, Go
  `NewBoxEncryptWriter`/`NewPassphraseDecryptReader`), tested against shared vectors and
  `uacrypt` in both directions.

### Changed

- **Breaking: `uacrypt kalyna-cmac` removed** (T-298, `docs/DECISIONS.md` D-247): DSTU 7624 §9's
  CMAC can be forged from chosen messages (`MAC(0-block || Y)` is the block encryption of `Y`).
  Running it prints the reason. `hazmat::kalyna_cmac` stays in `dstu-core` for interop with the
  standard's text, with the warning in its docs.
- **Breaking: `crypto_box` format v3** (D-239): `0x03 || KEM ciphertext || <stream file>`.
  `seal` writes it and `open` reads only it, in the core, the C ABI and every binding; a blob from
  0.4-0.6 is refused as an unsupported version, and 0.6 cannot open 0.7 output.
- **`uacrypt box-seal`/`box-open` are memory-bounded** (T-265), like `encrypt`/`decrypt`;
  `box-open` still opens files from 0.4-0.6 (read whole). With `--out -`, `box-open` now prints
  verified records as it goes and reports INCOMPLETE on a later failure, like `decrypt`.
- **Breaking (C ABI):** `DSTU_BOX_SEAL_OVERHEAD`/`DSTU_BOX512_SEAL_OVERHEAD` are replaced by
  `DSTU_BOX_OPEN_MIN_OVERHEAD` (183) / `DSTU_BOX512_OPEN_MIN_OVERHEAD` (311); size `dstu_box*_seal`
  with `dstu_box*_sealed_len`; `dstu_box*_open`'s plaintext length is now at most `sealed_len`
  minus that constant, not exact. C++/.NET/Go constants renamed accordingly.
- **C++/.NET/Go `Box*.Open`** report a 0.4-0.6 blob shorter than a v3 one as an unsupported version,
  not as too short (T-269).
- **`uacrypt` buffers file input and output** (T-286): `encrypt`/`decrypt` about 11% faster on
  Windows, 2-3% on Linux/aarch64.
- **`crypto_box`/`crypto_box512` `open` about a third faster** (T-287): `SecretKey` computes its
  public key once, when it is built, instead of on every `open`; `SecretKey::from_bytes` and
  `generate` are slower by the same amount.

- **Windows release binary links the C runtime statically** (T-295, `docs/DECISIONS.md` D-238):
  `uacrypt.exe` no longer needs the Visual C++ redistributable (`VCRUNTIME140.dll`).

### Fixed

Security advisory GHSA-6x5f-x3rf-6r48 covers T-298, T-299, T-300, T-301 and T-303 below.

- **`dstu-core`: DSTU 4145 verifying keys with a coordinate >= 2^m are refused** (T-299,
  `docs/DECISIONS.md` D-246). Such bytes verified on std builds (several encodings of one key) and
  failed on no_std builds; `Point::is_on_curve` now rejects them, so every entry point (CLI, C ABI,
  bindings) agrees. No API change.
- **`dstu-core`: `hazmat::dstu9041::encryption*::encrypt` refuses a degenerate recipient point**
  (T-307, D-248): `EncryptError::InvalidPublicKey` for `q` off the curve or of order 1, 2 or 4 -
  **breaking (hazmat):** a new variant on an exhaustive enum.
  `crypto_box*` was not affected. The docs' group-structure argument is corrected (`Z/2 x Z/2 x
  Z/n`; no point of order 4 exists).
- **`dstu-core`: key, nonce and seed copies are wiped** (T-302, D-249): Kupyna's state under KMAC,
  the Kalyna key schedule's temporaries, KW intermediates, GCM's `H`, the DSTU 4145 nonce, and
  dstu9041's `Message` (whose `Debug` no longer prints the seed).
- **`uacrypt`: output files are owner-only on Windows too** (T-300, D-250): a protected ACL for the
  current user, set when the file is created, instead of the folder's inherited ACL.
- **`uacrypt`: Ctrl-C no longer leaves a temp file with decrypted data** (T-301, D-252), nor the
  empty `--out` placeholder that made the re-run refuse.
- **`uacrypt hash --check` reads only local regular files** (T-303, T-309): a device, FIFO,
  directory or (Windows) UNC, `\\?\`, `\\.\` or `\??\` entry in the list is reported as failed
  without being read.
- **`uacrypt`: bounded reads** (T-304, D-251): `verify --sig` reads at most 67 bytes; a 0.4-0.6
  `box-open` file is read only from a regular file, not stdin.
- **`uacrypt`: an argument that is not valid Unicode is a usage error** (T-305), not a panic.
- **PHP binding CI:** `webpki-root-certs` 1.0.10 (T-308, RUSTSEC-2026-0383, a build-only
  dependency of `ext-php-rs`).

## [0.6.0] - 2026-10-11

### Added

- **`dstu-core`: one stream-file codec**, `crypto_secretstream::FileEncryptor`/`FileDecryptor`
  (T-284, `docs/DECISIONS.md` D-235): the `uacrypt encrypt` file format (D-208) implemented once,
  `no_std`. Reading takes exactly `next_len()` bytes per `feed` and an explicit `finish()` at end
  of input. New constants `CHUNK_BYTES`, `FILE_PREFIX_BYTES`, `RECORD_OVERHEAD_BYTES`,
  `MAX_RECORD_BYTES`; new `FileError`. The wire format is unchanged.
- **C ABI:** `dstu_secretstream_file_encryptor_*`/`dstu_secretstream_file_decryptor_*`
  (including `_last_error`), statuses `DSTU_ERR_CHUNK_TOO_LARGE` (15),
  `DSTU_ERR_BAD_CHUNK_LENGTH` (16), `DSTU_ERR_TRAILING_DATA` (17).
- New fuzz target `crypto_secretstream_file`.

### Changed

- `uacrypt` and all 8 language bindings read and write stream files through the codec. Their
  error messages for a malformed file are now the core's, the same in every language.
- **A stream with bytes after its `Final` chunk no longer yields that chunk anywhere**:
  `uacrypt decrypt --out -` and the Node.js reader used to print or emit it before finding the
  extra bytes.
- **Java binding 0.2.0** (T-275): `SecretStreamEncryptor.complete()` flushes the sink, `flush()`
  forwards, and `close()` closes the sink (`SecretStreamDecryptor.close()` closes its source), as
  `java.io` filter streams do. `close()` still never writes the `Final` chunk.

### Fixed

- **C ABI: overlapping input and output buffers are refused** (T-244, D-236): a function returning
  `DstuStatus` gives `DSTU_ERR_INVALID_ARGUMENT`, a `void` one writes nothing. In-place calls were
  undefined behaviour. `dstu_memzero` now uses volatile writes (`zeroize`).
- One large write into a stream writer took quadratic time in Java and PHP (T-276; 16 MiB took
  5-8 s), and the same buffer shape existed in Python and Ruby. Every writer now seals full
  chunks straight from the caller's buffer.
- The PHP stream writer ignored failed or short `fwrite()` calls (only a notice), so a full disk
  produced a corrupt file without an error (T-274). It now throws.
- The Java reader printed a declared length of `0xFFFFFFFF` as "-1 bytes" (T-277).
- `cargo xtask python` ran a PATH `pytest` that tested a stale installed package instead of the
  fresh `maturin develop` build (T-289).

### Internal

- Shared stream-file vectors grew from 7 to 15 cases (T-277): data after `Final`, oversized
  lengths, no `Final`, cuts inside a record, an unknown tag, a tampered tag.
- The Java leak test measures native memory only (T-231, D-234); the slowest Miri file runs as 6
  shards (T-296).
- Bit-length arithmetic is overflow-checked (T-283): Kalyna GCM/GMAC refuse a length past
  2^61 - 1 bytes with `InvalidLength`; Kupyna and Kupyna-KMAC compute the 96-bit length field in
  `u128`. No real input reaches either bound.
- The `alloc` feature is documented as reserved: it enables nothing (T-281).
- Secret hygiene (T-242, D-237): more intermediates are wiped (DSTU 9041 `kappa`/`T`/`M'`, the
  signing-nonce KMAC output, KMAC and KW buffers, capi key copies); `SigningKey::from_bytes` checks
  `d`'s range without a byte-wise early exit; scalars and field elements print `<redacted>`.

## [0.5.0] - 2026-10-09

### Changed - `uacrypt` CLI (breaking)

- **Exit codes are split** (T-255, `docs/DECISIONS.md` D-211): 1 = the input was checked and
  rejected (authentication failure, bad signature, malformed data), 2 = usage error, 3 = a file or
  key could not be used. Previously every failure was 1.
- **Stricter command line.** A repeated flag is an error instead of silently using the last value;
  `--key --in x` is a missing value, not a key path; a bare positional argument is an error.
  `--flag=value` is accepted. New `uacrypt help [command]`, and "did you mean" suggestions for
  commands, subcommands and flags. A missing `kalyna-*` subcommand is reported as such, not as a
  bogus `--encrypt|decrypt` flag.
- `verify` prints `Signature OK (DSTU 4145, m=...)` to stderr on success (stdout stays empty).
- Help text: no internal decision/task numbers in the top-level and everyday-command help, an
  `EXIT STATUS` section, and `--iterations` no longer listed for everyday commands (still accepted,
  `docs/PERFORMANCE.md`). `keygen`'s "already exists" message lost its run of spaces.
- Library API of the `uacrypt` crate: `CliError::UnknownCommand`/`UnknownFlag` are struct variants
  with a `suggestion`; new `RepeatedFlag`/`MissingValue`/`FlagTakesNoValue`/`UnexpectedArgument`/
  `MissingSubcommand`; `WrongLength::what` is a `LengthOf` enum; `CliError::exit_code()`.
- **Typed key files** (T-256, `docs/DECISIONS.md` D-212). Every key that `keygen`, `sign-*` and
  `box-*` write, and that `encrypt`/`decrypt`/`sign*`/`verify`/`box-*` read, is now one text line
  `<kind>:<key hex>:<check>` (`docs/CLI.md` "Key files"). A command given a key of another kind
  refuses it by name before doing any work (for example a box secret key passed to `box-seal`,
  which 0.4 could accept and seal a file nobody can open). A mistyped or edited key fails its check
  value. Verifying keys lose the 0.4 curve byte; the key line names the curve.
  **Migration:** raw key files from 0.4 and older are refused; convert each once with
  `uacrypt key-import --kind <kind> --in old.key --out new.key` (kinds: `symmetric`,
  `sign163-secret`/`-public`, `sign257-secret`/`-public`, `box256-secret`/`-public`,
  `box512-secret`/`-public`). The lower-level `kalyna-*`/`strumok-crypt`/`kupyna-digest`
  commands keep raw keys. Library API: new `KeyKind`, `CliError::KeyFileNotTyped`/
  `KeyFileMalformed`/`KeyCheckMismatch`/`KeyKindMismatch`/`UnknownKeyKind`/`KeyImportCurveByte`;
  `SignVerifyUnsupportedCurve` is gone.
- **Curve twins removed** (T-257, `docs/DECISIONS.md` D-213). The curve is chosen once, by
  `sign-keygen`/`sign-keygen257` or `box-keygen`/`box-keygen512`, and every other command reads it
  from the typed key. **Migration:** `sign-pubkey257` -> `sign-pubkey`, `sign257` -> `sign`,
  `box-pubkey512` -> `box-pubkey`, `box-seal512` -> `box-seal`, `box-open512` -> `box-open`; the
  old names fail with a usage error (exit 2) that names the replacement. File formats are
  unchanged. Library API: the `*257`/`*512` sign/box `parse_*`/`run_*` functions and
  `Box512*Args` go (`run_sign_keygen257_command`/`run_box512_keygen_command` stay, the latter now
  taking `BoxKeygenArgs`); `CliError::Box512*` merge into the `Box*` variants,
  `BoxOpenTruncated`/`BoxOpenFailed` carry the key's curve; new `CliError::RemovedCommand`.
- **No silent overwrite** (T-258, `docs/DECISIONS.md` D-214). `encrypt`, `decrypt`,
  `sign`, `box-seal`, `box-open` and every lower-level command refuse an existing output file
  (exit 3) unless given the new `--force`; in-place `--in` = `--out` needs `--force` too. A failed
  command leaves no output or temp file, and with `--force` the old file stays unchanged. An
  output naming another output or one of the command's key inputs (`decrypt --key k --out k`) is
  a usage error, even with `--force`. `sign-pubkey`, `box-pubkey` and `key-import` of a
  public key now also never replace an existing file (they silently did, so
  `box-pubkey --key k --out k` could destroy the secret key); key-writing commands take no
  `--force`. On Unix every output file is created `0600`. **Migration:** scripts that rewrite the
  same output add `--force`. Library API: every non-key `*Args` gains `force: bool`; new
  `CliError::OutputExists`/`SameOutputPath`.
- **`--force` never replaces a key file** (T-268, `docs/DECISIONS.md` D-216). An existing `--out`
  that is a typed key file (secret or public, even a damaged one) is refused with exit 3 by every
  command, with or without `--force`; so is an existing output that cannot be read to check.
  Library API: new `CliError::OutputIsKeyFile`/`OutputUncheckable`.
- **`hash` works like `sha256sum`** (T-259, `docs/DECISIONS.md` D-215). `hash --in <path>` prints
  `<64 hex digits>  <path>` to stdout instead of writing a binary digest file; `hash --check
  <file>` verifies such lines, printing `<path>: OK`/`FAILED` and exiting 1 if any listed file does
  not match or cannot be read. A malformed check file (strict format, at most 16 MiB) is rejected
  whole, naming the line, before anything is hashed. A path that is not UTF-8 or contains a
  control character is refused (exit 2). **Migration:** `hash --in f --out d` becomes
  `hash --in f > d` (a text line, not 32 raw bytes); `hash` no longer takes `--out`/`--force`.
  For the old raw digest file use `kupyna-digest --variant 256 --in f --out d`. Library API:
  `HashArgs` is an enum (`File`/`Check`); new `CliError::MissingOneOf`/`ExclusiveFlags`/
  `HashPathUnprintable`/`HashCheckTooLarge`/`HashCheckEmpty`/`HashCheckUtf16`/
  `HashCheckMalformed`/`HashCheckFailed`. On Windows, create check files with PowerShell 7 or
  cmd: Windows PowerShell 5.1's `>` writes UTF-16, which `--check` refuses by name.
- **stdin and stdout via `-`** (T-260, `docs/DECISIONS.md` D-217). `--in -` reads stdin in
  `encrypt`, `decrypt`, `hash`, `sign`, `verify`, `box-seal`, `box-open`; `--out -` writes stdout
  in `encrypt`, `decrypt`, `sign`, `box-seal`, `box-open` and prints the public key of
  `sign-pubkey`, `box-pubkey` and public `key-import`. Binary output to a terminal is refused
  (exit 2); secret keys never go to stdout; `--force` with `--out -` is a usage error.
  `hash --check -` reads the list from stdin; a `-` line in a list is reported as FAILED, never
  read from stdin. `decrypt --out -` prints only verified chunks, and if the stream then fails it says the output
  is INCOMPLETE and exits non-zero - check the exit status (`set -o pipefail`). **Migration:** `-`
  is now refused by every other path flag (`--key`, `--sig`, the lower-level
  commands); a file named `-` is `./-`. `decrypt` names Windows PowerShell 5.1's UTF-16
  redirection when a file starts with a byte-order mark. Library API: `Source`/`Sink`; the
  `in_path`/`out_path` of `SecretstreamArgs`, `SignArgs`, `VerifyArgs` (`in_path`),
  `BoxSealArgs`, `BoxOpenArgs`, and the `out_path` of `SignPubkeyArgs`, `BoxPubkeyArgs`,
  `KeyImportArgs` use them; `HashArgs::File`/`Check` hold a `Source`; new `CliError::StdioNotAccepted`/
  `SecretKeyToStdout`/`ForceWithStdout`/`BinaryToTerminal`/`StdoutIncomplete`.
- **Progress line** (T-261, `docs/DECISIONS.md` D-218). `encrypt`, `decrypt`, `hash`, `sign` and
  `verify` show `uacrypt: 1.2 GiB / 4.0 GiB (30%)` on stderr for an `--in` file of 64 MiB or more,
  or a byte counter for stdin once 64 MiB have been read - only when stderr is a terminal, at most
  10 redraws a second, erased before the result or error is printed. No flag, no new dependency;
  with stderr redirected or piped nothing changes.

### Added

- **Passphrase encryption** (T-262, `docs/DECISIONS.md` D-219), like `age -p`:
  `encrypt --passphrase` asks twice on the terminal without echo, `encrypt --passphrase-file
  <path>` reads the first line of a file (for scripts); `decrypt` recognises a passphrase file by
  its first byte and asks once, or takes `--passphrase-file`. Argon2id with libsodium's
  `MODERATE` limits (256 MiB, t=3, about a second per run); a 28-byte header (`0x50`, versions,
  costs, salt) in front of the usual stream. `decrypt` names the other kind when given a key for
  a passphrase file or the reverse. New dependency: `rpassword` 7.5.4 (+ `rtoolbox`), owner
  decision P1; `uacrypt` now enables `dstu-core`'s `pwhash` feature. Ctrl-C at the prompt on
  Linux/macOS exits by SIGINT with the terminal restored (`libc` is now a direct Unix
  dependency: SIGINT is ignored while the prompt is open, `uacrypt`'s first `unsafe`); inside
  Git Bash's mintty window the prompt is refused - use `winpty`, another console or
  `--passphrase-file`. On Windows, Ctrl-C at the prompt puts the console input mode back before
  the process ends (T-271; `windows-sys` is now a direct Windows dependency). Library API: new
  `Credential`, `parse_encrypt_args`/`parse_decrypt_args` replace `parse_secretstream_args`,
  `SecretstreamArgs::key_path` becomes `credential`; new `CliError::PassphraseNoTerminal`/
  `PassphraseMintty`/`PassphraseEmpty`/`PassphraseMismatch`/`PassphraseFileInvalid`/
  `PassphraseFormatUnsupported`/`PassphraseParamsUnsupported`/`PassphraseWrong`/
  `PassphraseDerive`/`DecryptNeedsKey`/`DecryptKeyForPassphraseFile`/`PassphraseFlagOnDecrypt`.
- `dstu_core::crypto_pwhash::derive_key` (libsodium's `crypto_pwhash`: Argon2id to a 32-byte key,
  byte-identical to libsodium, vectors in `tests/vectors/pwhash/derive_key.json`),
  `Strength::cost`/`from_cost`, `SALT_BYTES`/`KEY_BYTES`, and `PwHashError::OutOfMemory`/`Derive`
  (Argon2's memory is reserved fallibly; breaking for an exhaustive `match` on `PwHashError`). Not
  in the bindings or the C ABI yet (T-269).

### Security

- **`crypto_pwhash::verify_password` checks the hash string before running Argon2** (0.5.0,
  GHSA-4644-j77c-h3hg, T-272, `docs/DECISIONS.md` D-222). It took the algorithm and costs from the string it was given,
  so a crafted string with a huge memory cost ended the calling process (an allocation abort,
  not a catchable error, also through the C ABI and every binding), and argon2d, version 0x10 and
  arbitrarily low or high costs were verified. Now only what libsodium verifies is accepted -
  `argon2id` or `argon2i`, `v=19`, exactly `m`/`t`/`p` - with memory up to 1 GiB, memory x passes
  up to the `Sensitive` preset's, a salt of 8+ bytes and a tag of 16-64 bytes; anything else is
  `false` before any memory is allocated. Hashes from `hash_password` and libsodium still
  verify; the default costs of PHP's `password_hash` and argon2-cffi are inside the bounds.
  Every binding now runs the shared `tests/vectors/pwhash/verify.json` cases through its own
  wrapper. The Python, npm and RubyGems packages carrying this fix are 0.3.0.
- **Kalyna-GCM/GMAC's software GHASH no longer indexes a table with the secret key** (0.5.0,
  GHSA-4644-j77c-h3hg, T-273, `docs/DECISIONS.md` D-223). On `no_std` builds and CPUs without PCLMULQDQ/PMULL, the
  field multiply read one of 16 table rows chosen by the GHASH key `H`, a cache-timing exposure
  for `crypto_secretbox`, `crypto_secretstream` and `crypto_box`. It is now a masked multiply,
  checked branch-free in release asm; output is unchanged, the software field multiply is
  1.2-1.4x slower.
- **Secret-dependent branches removed from DSTU 4145 and DSTU 9041 field arithmetic** (0.5.0,
  GHSA-4644-j77c-h3hg, T-290, `docs/DECISIONS.md` D-225).
  - The bit-mask selects in the source compiled to conditional branches. They branched on operand
    bits in the software GF(2^m) multiply behind `crypto_sign`/`crypto_sign257` (`no_std` builds
    and CPUs without PCLMULQDQ/PMULL). They also branched on whether a sum was at least `p` in the
    prime-field add and reduction behind `crypto_box`/`crypto_box512`, on every platform.
  - Every such mask now passes through a compiler barrier, checked branch-free in release asm on
    x86_64, thumbv7em, riscv32imc and aarch64. Output is unchanged.
  - `crypto_box` is about 1.57x slower and `crypto_box512` about 1.19x slower. The software
    GF(2^m) multiply is about 1.7x faster.
- **Secret-dependent branches removed from 64-bit carry arithmetic on 32-bit RISC-V** (0.5.0,
  GHSA-4644-j77c-h3hg, T-291, `docs/DECISIONS.md` D-226/D-227).
  - RV32 has no conditional select. On riscv32 (ESP32-C3 class, `no_std`), every carry and borrow
    in the 64-bit limb arithmetic compiled to a branch on limb data. That covered the prime-field
    add, sub and multiply behind `crypto_box`/`crypto_box512`, and the DSTU 4145 scalar add and
    multiply behind `crypto_sign`/`crypto_sign257` (`s = e + d*r`, with the signing key `d`).
  - Carries and borrows are now computed with bitwise operations only, the same code on every
    target. Checked in release asm on x86_64, thumbv7em, riscv32imc and aarch64, and on riscv32imc
    and thumbv7em also at `opt-level` `s` and `z`. Output is unchanged.
  - `crypto_box`/`crypto_box512` are about 2x slower on x86_64 on top of T-290's cost. Signing is
    unchanged.
  - CI now rebuilds this release asm on every push and fails if a compiler update brings such a
    branch back (`cargo xtask asm-check`, T-292, `docs/DECISIONS.md` D-229).
- Kalyna-XTS tweak doubling (`gf2m_wide` `double()`) now applies its reduction under a mask
  instead of an `if` on the secret top bit. The compiled code was already branch-free on x86_64
  and Cortex-M4; now the source guarantees it on every backend. Output is unchanged (T-282).

## [0.4.0] - 2026-10-08

### Security

- **Breaking wire-format change (0.4.0).** `crypto_secretbox` and `crypto_secretstream` now bind
  each ciphertext's true length into its authentication tag, and `crypto_secretstream`'s
  `PullState::pull` accepts only a full 16-byte tag. This closes an integrity weakness in earlier
  releases (GHSA-j2w3-628p-qw92). `crypto_box`/`crypto_box512` also bind the KEM
  ciphertext and the recipient public key into their stream key (T-232/T-238/T-248,
  `docs/DECISIONS.md` D-200/D-201).
- **Every sealed blob starts with a format-version byte.** This covers `crypto_secretbox`,
  `crypto_box` and `crypto_box512`, and the version byte is currently `2`. A blob from another
  version almost always fails with a new `UnsupportedVersion` error, or
  `DSTU_ERR_UNSUPPORTED_VERSION` (13) in the C ABI. A 0.3.x blob had no version byte, so the ~1 in
  256 of them whose first byte happens to be `0x02` fail as an authentication failure instead. The C ABI overheads grow by one byte: `DSTU_SECRETBOX_OVERHEAD` 49,
  `DSTU_BOX_SEAL_OVERHEAD` 177, `DSTU_BOX512_SEAL_OVERHEAD` 305 (D-202).
- **Stream files (`uacrypt encrypt` and every binding's stream writer) start with a format-version
  byte too**, bound into the stream's key derivation, and every record but the last must be exactly
  8192 bytes. `decrypt` and every binding's reader name an unsupported version and reject a short
  non-final record. `uacrypt encrypt` no longer risks writing a short record on a short read.
  `crypto_secretstream` and `crypto_box` tags change once more (D-208).
- **Migration: data written by 0.3.x cannot be opened by 0.4.0.** That includes `uacrypt encrypt`
  files, `box-seal` files, and blobs from any binding. Decrypt it with the release that wrote it
  before upgrading, then re-encrypt. The 0.3.x GitHub release binaries stay available for this.
- **`crypto_sign257::SigningKey::generate` now draws from the whole range `[1, n-1]`.** Earlier
  releases drew only from about 1/64 of it (T-239). Keys generated by those releases (via the
  library, any binding, or `uacrypt sign-keygen257`) stay valid, but we recommend regenerating
  them. Imported keys (`from_bytes`) were never affected, and `m=163` keys are unaffected.
- **C ABI: enum arguments are now `uint32_t` and are range-checked** (T-240). This affects
  `dstu_pwhash_hash_password`'s `strength` and `dstu_secretstream_push`'s `tag`. Before, an
  out-of-range value from C, Go, .NET or C++ was undefined behavior inside the library. Now it
  returns the new `DSTU_ERR_INVALID_ARGUMENT` (14). The `DSTU_PWHASH_*`/`DSTU_TAG_*` constants are
  unchanged, so C and C++ callers only need to recompile. The Go, .NET and C++ bindings report it as
  an argument error.
- **`uacrypt` file handling (T-241).**
  - Every `*-keygen` command now refuses to overwrite an existing `--out`, so a repeated run can no
    longer destroy a key. Delete the old file first if you really want a new key.
  - Secret keys are written with mode `0600` on Unix. Before this they were `0644`, readable by
    every local user.
  - `encrypt`/`decrypt`/`strumok-crypt` write through a temp file with a random name, created
    exclusively (a pre-planted symlink makes the command fail instead of being followed), with mode
    `0600` and synced to disk before the final rename. Their outputs are now `0600` on Unix too.
  - **Check the permissions of key files generated by earlier releases** (e.g.
    `chmod 600 key.bin`).
- **DSTU 4145 `m=163` verification now fully validates the public key** (`n*Q = O`, as `m=257`
  already did, T-245b). Earlier releases accepted a key of order `2n`. Anyone could derive one from
  someone else's public key, and about half of that person's existing signatures would then also
  verify under the derived key. No new message could be forged. Verification now costs one more
  scalar multiplication.
- `crypto_secretstream` refuses a chunk once its counter would wrap. This takes 2^64 - 1 chunks,
  so it is unreachable in practice. The new `SecretstreamError::CounterExhausted` variant is
  `DSTU_ERR_FINALIZED` in the C ABI (T-245a).

### Added

- Verifiable releases (T-252). Every GitHub Release now carries `SHA256SUMS` with a Sigstore
  keyless signature (`SHA256SUMS.sigstore.json`), a CycloneDX SBOM for `uacrypt`, and a GitHub
  build-provenance attestation for every asset. The `uacrypt` binaries are built with
  `cargo auditable --locked`, so `cargo audit bin` can check them. See "Verifying a downloaded
  release" in `docs/CLI.md`.
- The Python and npm packages move to 0.2.0 and the Ruby gem to 0.2.0, carrying the breaking
  format changes above.
- `uacrypt` documents its file formats. `docs/CLI.md` has a new "File formats" section with every
  command's byte layout and why the everyday commands write containers rather than bare
  ciphertext. `uacrypt --help` has a short FILE FORMATS block, and `encrypt`/`box-seal`/`box-seal512`
  have an OUTPUT FORMAT block. `uacrypt --version` now also prints the container format version
  (`uacrypt 0.x.y (container format 2)`). `kalyna-gcm`/`kalyna-gmac --help` warn that their raw
  outputs do not bind the exact length (D-200).

- Canary CI (`.github/workflows/canary.yml`, `cargo xtask canary`, T-226): a daily scheduled
  workflow that re-resolves `Cargo.lock` fresh against current crates.io before building/testing
  the root Cargo workspace, catching a semver-compatible dependency update that breaks the build
  before a human notices. Escalates to a GitHub Issue only after 3 consecutive scheduled failures
  (self-closes once green again). See `docs/DECISIONS.md` D-196.

### Fixed

- v0.3.8's RubyGems publish (Ruby bindings, `dstu_core`) actually completed - blocked by a pending
  PyPI/npm environment approval and a transient third-party (`cargo-binstall`/QuickInstall) outage
  on the `arm64-darwin` build, both unrelated to this repo's own code. Live on RubyGems.org as of
  this entry, all four platform gems. See `docs/DECISIONS.md` D-194.

- Whole-repo documentation-freshness audit (T-230, `docs/DECISIONS.md` D-199): ~20 files across
  workflow comments, top-level docs, pseudocode, and published crate READMEs had status claims
  frozen from before a later fix landed - most commonly registry-publish status (T-17/T-164) and
  Strumok's primary-text confirmation (D-197/D-198) that never propagated everywhere the old status
  was stated. `docs/CLI.md` was also missing 9 of `uacrypt`'s 27 real subcommands. See D-199 for the
  full finding-class breakdown.

### Changed

- **Breaking: Kalyna GCM, GMAC, CCM and CMAC now follow the DSTU 7624:2014 text** (checked against
  its draft edition, T-234; `docs/DECISIONS.md` D-204–D-206). Earlier releases followed UAPKI's
  `dstu7624.c`, which matches the standard's worked examples but not its text on other inputs.
  Affects `hazmat::kalyna_gcm`, `kalyna_gmac`, `kalyna_ccm` and `kalyna_cmac`, the matching
  `uacrypt kalyna-*` commands, and every `crypto_secretbox`/`crypto_secretstream`/`crypto_box` tag
  (their internal AAD is never block-aligned):
  - GCM/GMAC: a partial last AAD block is padded with `0x80`, and the tag covers the true lengths.
    Tags change whenever the AAD or the data is not block-aligned.
  - CCM: the flag byte marks AAD presence, an empty AAD no longer adds a header block, and the AAD
    length block follows §13.2. Tags change for an empty AAD (the `uacrypt kalyna-ccm` default) and
    for some AAD lengths.
  - CCM and CMAC reject an empty message (`CcmError::EmptyPlaintext`, `CmacError::EmptyMessage`).
    `Kalyna*Cmac::mac`/`mac_with_cipher` now return `Result`.
  - **Security:** GCM with an empty AAD *and* empty data, and GMAC over an empty message, are
    rejected (`GcmError::EmptyInput`, `GmacError::EmptyMessage`; §12.1 requires `|O|+|M| >= 1`).
    Earlier releases returned `E_K(0)` there, which is the GHASH key: anyone who obtained that
    tag could forge tags under the same key (GHSA-wqmx-6fx4-jr5r, D-207).
    `Kalyna*Gmac::mac`/`mac_with_cipher` now return
    `Result`. `crypto_*` never hit this (its internal AAD is never empty).

  Where UAPKI and Bouncy Castle 1.85 read these modes differently, see `docs/COMPATIBILITY.md`.
- New DSTU 7624 annex vectors: Kalyna-CTR for all five variants, CFB q=8 bits, CBC 512/512 decrypt.
  DSTU 7564 annex Б's six bit-length Kupyna examples are now checked too, including every
  intermediate state.
- Strumok (DSTU 8845:2019) keystream vectors are now confirmed against the official standard text
  itself (Додаток Д, obtained as a genuine library scan), not just UAPKI-attributed - a new
  permanent test module (`crates/dstu-core/tests/strumok.rs`'s `official_annex_d_vectors`) checks
  `hazmat::strumok`'s output directly against the standard's own printed worked examples, all 8
  cases (4×256-bit, 4×512-bit) passing. Status text updated everywhere it appeared: both vector
  JSON files, the crate's own doc comment, `docs/ORACLES.md`, and the gh-pages landing page (both
  languages). Internal constant tables (S-box, Tᵢ[a], Mulα) remain corroborated only indirectly, not
  independently transcription-verified. See `docs/DECISIONS.md` D-197.

- Strumok's `Tᵢ[a]`/`Mulα`/`Mulα⁻¹` constant tables spot-checked (~100 of 2560 entries, spread
  across all 10 tables) directly against the genuine DSTU 8845:2019 scan - zero mismatches. Not a
  full transcription verification, but raises confidence beyond D-197's "corroborated only at the
  entries the 8 vectors reach." See `docs/DECISIONS.md` D-198.

- `bindings/ruby`'s gemspec/Cargo.toml description and README, plus root `README.md` and the
  gh-pages landing page (both languages), updated to reflect RubyGems actually being live - same
  stale "not yet published" pattern already fixed once for PyPI/npm/crates.io (D-191). See
  `docs/DECISIONS.md` D-194.

- Root `README.md` restructured following real-world convention from libsodium/age/RustCrypto:
  badges row, a short plain-language pitch, one verified code example, everything else linked to
  dedicated docs instead of inlined. The full CLI walkthrough moved to a new `docs/CLI.md`
  (published in the mdBook knowledge base); the repository-structure tree, dev-environment setup,
  and Windows-specific troubleshooting moved to `docs/CONTRIBUTING.md`. See `docs/DECISIONS.md`
  D-192.
- gh-pages landing page (`index.html`/`uk/index.html`, not a crate release): externalized ~287
  KB/page of base64-inlined webfonts to real cacheable `fonts/*.woff2` files, dropped an IBM Plex
  Sans "600" face that turned out to be byte-identical to the 400 face (buttons were silently
  rendering non-bold glyphs under a false bold label), and fixed a second stale "v0.3.6 released"
  status blurb the README pass above hadn't reached. See `docs/DECISIONS.md` D-193.

## [0.3.8] - 2026-08-13

### Fixed

- `publish to RubyGems` failed instantly on v0.3.7's real release run (after all four
  `build-ruby-gems` platforms passed): `rubygems/configure-rubygems-credentials@v1` doesn't exist
  - that action only publishes full semver tags (`v1.0.0`/`v2.0.0`/`v2.1.0`), no floating `v1`/`v2`
  major alias. Pinned to the exact SHA `rubygems/release-gem`'s own `action.yml` uses internally
  for this same step (`v2.1.0`). See `docs/DECISIONS.md` D-190's second update.

## [0.3.7] - 2026-08-13

### Fixed

- Root `README.md`'s "Language bindings" table and the website's "Bindings" section both still
  said "not published to any package registry" and linked only this repo's own README, even though
  Python/Node.js were already live on PyPI/npm as of v0.3.6 - same class of bug as D-191, found
  while answering whether the site links registries as well as the repo. Both now link the README
  (full docs, every binding) and the registry page (the actual install command) side by side where
  a binding is published. See `docs/DECISIONS.md` D-191's addendum.
- `build-ruby-gems` failed on all four platforms on v0.3.6's actual release run: `magnus 0.7.1`
  doesn't support Ruby 4.0's changed C ABI, and `oxidize-rb/actions/cross-gem`'s default
  `ruby-versions` cross-compiled against Ruby 4.0 anyway. Pinned `ruby-versions` explicitly to
  `3.1,3.2,3.3,3.4`, matching what `bindings-ruby.yml`'s own test job and the gemspec's
  `required_ruby_version` already cover. See `docs/DECISIONS.md` D-190's update.
- The root `README.md` and website status banners had grown, release over release since v0.3.3,
  into a dense wall of text restating every past release's own detail. Shortened both to a single
  current-state line, pointing to `docs/CHANGELOG.md` for what changed each release instead of
  re-narrating it in the banner itself.

## [0.3.6] - 2026-08-13

### Added

- `build-ruby-gems`/`publish-rubygems` jobs in `release.yml` (T-164): cross-compiled RubyGems
  native gem publishing for `dstu_core` (`x86_64-linux`, `aarch64-linux`, `arm64-darwin`,
  `x64-mingw-ucrt`) via `oxidize-rb/actions/cross-gem`, OIDC Trusted Publishing against a
  pre-registered pending publisher. Dormant behind the `rubygems` GitHub Environment approval
  gate until the next tag. See `docs/DECISIONS.md` D-190.

### Fixed

- The already-live PyPI and npm package pages (`dstu-core`) still had README/description text
  written pre-publish, claiming "provisional, not yet published" and offering only from-source
  build instructions - no `pip install dstu-core`/`npm install dstu-core` anywhere. Fixed the
  README and every short description field (`pyproject.toml`, `package.json`, both crates'
  `Cargo.toml`, module doc comments) for both bindings, bumped both to `0.1.1` so the fix actually
  reaches the live registry page (PyPI/npm render metadata from the latest published version).
  `uacrypt`'s crates.io description ("CLI over dstu-core") replaced with a real sentence. Ruby's
  gemspec had a distinct, more serious bug caught in the same sweep: `README.md` was never in
  `spec.files` at all, so the gem would have shipped with no description page content on its first
  publish - fixed ahead of that first publish. See `docs/DECISIONS.md` D-191.

## [0.3.5] - 2026-08-13

### Added

- `dstu-core-linux-arm64-gnu` - a new npm platform package for the Node.js bindings
  (`aarch64-unknown-linux-gnu`), built natively on GitHub's `ubuntu-24.04-arm` hosted runner (GA for
  public repos since 2025-08-07), no cross-compile toolchain needed.

### Fixed

- v0.3.4's npm publish (with the idempotency fix from that release) correctly skipped the two
  already-published platform packages and reached `dstu-core-win32-x64-msvc`, but that package hit
  npm's own spam-detection block again - the same block from v0.3.3, confirmed not time-based (it
  reproduced identically after a 3+ hour wait). Deferred that one platform package explicitly
  (`publish-npm` now skips it outright rather than attempting and tolerating the failure) so the
  rest of the publish - root `dstu-core` and the two working platform packages - isn't blocked by
  it. See `docs/DECISIONS.md` D-189 for the full incident, the research into what actually resolves
  this class of npm block (contacting npm support - renaming doesn't, per a real precedent), and
  what un-defers it once support clears the name.

## [0.3.4] - 2026-08-13

### Fixed

- v0.3.3's npm publish got past the provenance/access fix but hit npm's own spam-detection
  heuristic on the 3rd platform subpackage (`dstu-core-win32-x64-msvc`) after two succeeded
  (`dstu-core-linux-x64-gnu`, `dstu-core-darwin-arm64` both published live). Retrying the same
  tag's job after waiting failed differently: `napi prepublish` (the `prepublishOnly` hook driving
  the whole publish) is not idempotent - its per-platform loop aborts the entire command, root
  package included, the instant `npm publish` fails on any one platform, with no tolerance for
  "this version already exists". The retry died on the 1st platform (already published from the
  prior attempt) and never reached the 3rd or the root package. Replaced the single
  `napi prepublish`-driven `npm publish --provenance` with explicit steps: set root
  `optionalDependencies` directly (the one other thing `napi prepublish` did), then publish each
  platform subpackage and finally the root package each tolerating an "already published" error
  instead of failing the whole job - so a partial-failure retry (the normal case here, given both
  npm's external spam heuristic and rate limits are outside this workflow's control) picks up
  wherever the previous attempt stopped.

## [0.3.3] - 2026-08-12

### Fixed

- `publish-npm`'s `napi prepublish` step failed publishing every platform subpackage
  (`Can't generate provenance for new or private package, you must set access to public`) - `npm
  publish --provenance` refuses to guess the intended access level for a package that's never been
  published, even unscoped ones. Added `"publishConfig": {"access": "public"}` to
  `bindings/nodejs/package.json` - `napi create-npm-dir` already copies that field into every
  generated subpackage (confirmed by reading its source), so this one line covers the root package
  and all three platform packages. Also added `--skip-gh-release` to the `prepublishOnly` script -
  `napi prepublish` tries to create/update a GitHub Release itself by default, redundant with (and,
  lacking `contents: write` in this job, failing 401 against) `release.yml`'s own
  `create GitHub release` job. Confirmed nothing had actually landed on the npm registry from the
  failed attempt before retrying (`registry.npmjs.org/dstu-core*` still 404).

## [0.3.2] - 2026-08-12

### Added

- `dstu-core` (Python bindings) is now genuinely live on [PyPI](https://pypi.org/project/dstu-core/)
  0.1.0 - the 0.3.1 tag's `publish-pypi` run actually went through (see Fixed, below), so this is
  the first release to reflect that as real instead of "prepared, not yet live."

### Fixed

- `environment: pypi`/`npm` in `release.yml` were referenced but never actually protected -
  GitHub auto-creates an environment with zero protection rules the first time a workflow
  references it, so the 0.3.1 tag's `publish-pypi` job ran straight through with no approval
  pause (harmless here - it was the intended package - but not the safety behavior this project
  claimed). Fixed via the GitHub API (`required_reviewers` added to both, project owner as
  reviewer) - not a file in this repo, recorded here so it isn't lost.
- `publish-npm`'s `npm install -g npm@latest` failed on Node 20 (`EBADENGINE` - npm's own latest
  version now requires Node >=22) before ever attempting a publish. Bumped to Node 22.
- npm (unlike PyPI) has no "pending trusted publisher" - a package that has never been published
  can't configure Trusted Publishing for itself at all (open upstream issue, `npm/cli#8544`,
  confirmed live 2026-08-12), so OIDC alone can never reach a first npm publish here. Added a
  one-time bootstrap path: `NODE_AUTH_TOKEN` from a repo secret (`NPM_TOKEN`, an npm token pasted
  directly into GitHub's own secret UI, never into any chat/session) covers only the first
  publish; once `dstu-core` exists on npm, Trusted Publishing takes over and both the env var and
  the secret get removed.
- `publish-pypi` had no `skip-existing`, so any future tag whose Python binding hasn't changed
  (its own version, 0.1.0, isn't lockstepped with the Rust crates' tag) would hard-fail
  re-uploading wheels PyPI already has, rather than skipping them.
- The 0.3.1 tag itself is stuck on an older commit that predates all of the above - none of these
  fixes could reach it by re-running its jobs (a git tag is a fixed pointer; re-running a job in
  an existing workflow run replays the workflow file as it existed at that commit, not the
  latest). This release exists specifically so npm's first real publish attempt runs against a
  workflow that has the fixes, not to add anything else on top of 0.3.1's own -
  crates.io/PyPI don't need re-publishing, just `dstu-core`/`uacrypt`'s version bumped to
  `0.3.2` so `cargo publish` has something new to accept.

## [0.3.1] - 2026-08-12

### Added

- `crypto_box512`/`crypto_sign257`: wired into `dstu-core-capi` and all eight language bindings
  (Python/Node.js/Ruby/Java/PHP/.NET/Go/C++) - both landed in `dstu-core` itself already, in 0.3.0
  above, without this wiring (`docs/TASKS.md` T-204, closed 2026-08-09/10). This release's Python
  wheel (and any other binding artifact attached to a GitHub Release) is the first to actually ship
  this surface outside the Rust crate itself.
- CI infrastructure for publishing the Python (`dstu-core`) and Node.js (`dstu-core`) bindings to
  PyPI and npm (`docs/TASKS.md` T-164/T-203) - both `publish-pypi`/`publish-npm` jobs in
  `release.yml` land dormant, gated behind their own GitHub Environment approval, and use OIDC
  Trusted Publishing exclusively (no token/secret stored anywhere) - the direct fix for a real
  crates.io token-leak incident T-203 records. **Intended as prepared-but-dormant** - see 0.3.2
  above for what actually happened (the dormancy itself had a real gap) and what shipped since.
  Packagist is deliberately not part of this pass -
  `bindings/php` is a compiled `ext-php-rs` extension, and Packagist only distributes Composer
  (PHP-source) packages (`docs/DECISIONS.md` D-144).

### Fixed

- `docs/TASKS.md` T-17 and `CLAUDE.md`'s "MVP scope" both still read "not started" for the
  crates.io publish that actually happened at 0.3.0 above - corrected to reflect reality
  (`docs/DECISIONS.md` D-159's stale-doc failure shape: no task-ID string in either sentence for a
  grep sweep to have caught).

## [0.3.0] - 2026-08-09

**First crates.io publish** (`docs/TASKS.md` T-17, `docs/DECISIONS.md` D-114) - both `dstu-core`
and `uacrypt`, completing the `publish-crates` CI job D-114 wired in for this exact tag. `uacrypt`
also stays available prebuilt via GitHub Releases as before - `cargo install uacrypt` is now an
additional option, not a replacement. This does not change the project's own honesty posture:
still pre-1.0, still not independently audited, and the headline provisional gaps tracked in
`docs/release-readiness.md` (D-05's Kalyna-alone AEAD assumption and Strumok's vectors, both not
yet confirmed against their primary DSTU texts) are unchanged by this release - see that document
and `docs/DECISIONS.md` for the full standing caveats, repeated here exactly as prominently as
0.2.0's own notes did below.

### Added

- `hazmat::dstu9041`: DSTU 9041:2020 hybrid (ECIES-style) asymmetric encryption over a twisted
  Edwards curve, `l(p)=256`/E256/1 only (D-47's "ship the recommended curve first" precedent) -
  `F_p` bignum arithmetic, twisted-Edwards point arithmetic, and encrypt/decrypt composition,
  verified against the standard's own worked example (`docs/TASKS.md` T-177).
- `crypto_box`: public-key encryption over `hazmat::dstu9041`, hybrid via KDF (a random seed sealed
  asymmetrically, expanded via `hazmat::kupyna_kdf`, then `crypto_secretstream` encrypts the actual
  message) - `seal`/`open`/`SecretKey`/`PublicKey` (32-byte compressed, `x`-coordinate only,
  `docs/TASKS.md` T-178, `docs/DECISIONS.md` D-169). `uacrypt box-keygen`/`box-pubkey`/`box-seal`/
  `box-open` CLI surface.
- `hazmat::dstu9041`: `l(p)=512`/E512/1, the second curve size after `l(p)=256` -
  `message512`/`fp512`/`curve512`/`encryption512`, same phased/test-first pattern, verified against
  the standard's own worked example; both `l(p)=256` security findings (an order-2 point, a
  cofactor-4 subgroup) independently re-derived and re-confirmed applicable, not assumed to carry
  over (`docs/TASKS.md` T-192).
- `crypto_box512`: direct `l(p)=512` sibling of `crypto_box`, `PublicKey`/`SecretKey` at 64 bytes,
  seed deliberately fixed at 32 bytes/256 bits (not `l(p)=512`'s full KEM capacity, D-182) -
  `seal`/`open`/`SecretKey`/`PublicKey`, `uacrypt box-keygen512`/`box-pubkey512`/`box-seal512`/
  `box-open512` CLI surface. Not yet wired into any language binding or `dstu-core-capi` (separate
  future task, T-193's own scope note) (`docs/TASKS.md` T-193, `docs/DECISIONS.md` D-182/D-183).
- `hazmat::dstu4145`: a second curve, `m=257` (`gf2m257`/`curve257`/`scalar257`/`signature257`) -
  what real Diia-issued qualified signatures actually use in production (confirmed from real
  issued certificates, not just the standard's own curve table), alongside the existing `m=163`.
  `crypto_sign257` wraps it as a full sibling of `crypto_sign` (`SigningKey`/`VerifyingKey`/
  `Signature`, deterministic Kupyna-KMAC nonce). `uacrypt sign-keygen257`/`sign-pubkey257`/
  `sign257` CLI surface; `uacrypt verify` reads a curve tag byte from `--key` and handles both
  `m=163` and `m=257` signatures through the one command (`docs/TASKS.md` T-199, `docs/DECISIONS.md`
  D-185/D-186).
- `uacrypt`: real binary-level (subprocess) smoke tests, `crates/uacrypt/tests/` - 75 tests
  spawning the actual compiled `uacrypt` binary (exit codes, stdout/stderr, real files), covering
  every leaf command's golden path plus targeted attack scenarios (T-199's tagged-verifying-key
  format, `crypto_secretstream`'s wire-format tamper resistance, cross-key-type confusion between
  same-length key files, `--in`==`--out` in-place usage, `--help` text checked as a pinned
  behavioral claim rather than prose, a constructed order-2/small-subgroup public key rejected by
  `verify --key` for both DSTU 4145 curves and by `box-open` for `crypto_box`/`dstu9041`
  (D-167 Finding 1's `r=p-1` case), an exhaustive missing-required-flag sweep across all ~34 leaf
  command shapes). Previously the entire 140-test suite only ever called the library's `run()`
  in-process (`docs/TASKS.md` T-200).
- `cargo xtask streaming-bounded`: release-build proof, against a real 200 MiB file, that
  `encrypt`/`decrypt`/`kupyna-digest`/`strumok-crypt` stay memory-bounded rather than buffering the
  whole input (D-42's claim, previously asserted only in a doc comment) - samples the real
  subprocess's OS-reported resident memory while it runs (`crates/uacrypt/tests/support/mod.rs`,
  one implementation per OS, no new dependency), with a `box-seal` control case proving the
  measurement can actually detect unbounded growth. `#[ignore]`d by default in a plain `cargo test`
  (needs a release build for realistic timing - a debug-profile run of the same property took over
  5 minutes and was killed before finishing); wired into `cargo xtask ci`'s optional layers and a
  new CI job matrixed across all three OSes (`docs/TASKS.md` T-200).

### Fixed

- `crypto_sign`/`hazmat::dstu4145` (`m=163`): `VerifyingKey::from_uncompressed_bytes` accepted a
  caller-supplied public key with no on-curve check, and `verify` never validated its own `q`
  parameter either - a signature could be forged against `Point::Infinity` or the curve's one
  order-2 point (cofactor `h=2`, confirmed dual-source against Bouncy Castle) without ever needing
  the real private key. Found auditing T-183, fixed immediately as a real vulnerability, not
  deferred to backlog. Three tests actively forge working `(r, s)` pairs against all three attack
  points to confirm rejection, rather than trusting a walkthrough (`docs/TASKS.md` T-189,
  `docs/DECISIONS.md` D-172).
- `uacrypt strumok-crypt`: `--in`==`--out` ("apply the keystream to this file in place") silently
  destroyed the input - exit code 0, 0-byte result, no error - instead of round-tripping. The
  streaming path opened `--out` via `File::create` (truncating it) before finishing reading `--in`.
  Found by T-200's own `--in`==`--out` smoke-test probe of the real binary, fixed with the same
  temp-file-then-rename discipline `encrypt`/`decrypt` already use (`docs/DECISIONS.md` D-187).

### Changed

- `hazmat::gf2m_wide`/`hazmat::dstu4145::gf2m163`: `multiply()` now dispatches to a hardware
  carry-less-multiply implementation (`PCLMULQDQ`/`PMULL`) at runtime when the CPU supports it and
  the `std` feature is enabled, falling back to the existing portable software path otherwise -
  `no_std`/embedded builds and CPUs without the instruction are unaffected. Real measured speedups:
  Kalyna-GCM 256-256 throughput up ~2.2-4.6x on top of the already-landed word-wise `reduce` fix,
  DSTU 4145 `sign`/`verify` up ~26-32x on the dev machine (`docs/TASKS.md` T-198,
  `docs/DECISIONS.md` D-184).

## [0.2.0] - 2026-08-02

Second tagged release - GitHub Releases only, no crates.io publish (`docs/TASKS.md` T-17 stays
separately gated, same posture as v0.1.0).

### Added

- `crypto_sign`/`uacrypt`: DSTU 4145 digital-signature CLI commands - `sign-keygen`, `sign-pubkey`,
  `sign`, `verify` (`docs/TASKS.md` T-124).
- `dstu-core`: `getrandom` Cargo feature - a `no_std`-compatible RNG path via `getrandom` 0.3's
  link-time custom backend, for targets without `std` (T-123, `docs/DECISIONS.md` D-74).
- Official Strumok-256/512 supplementary test vectors from two additional state-sourced supplements
  (beyond the existing UAPKI-attributed set), D-104.
- Kani bounded-model-check proofs for `gf2m163::reduce`'s two previously hand-argued claims,
  checked exhaustively over all 2^384 possible inputs (T-145).
- CodeQL advanced-setup CI migration, explicit least-privilege CI permissions (T-143); SonarCloud
  static analysis wired into CI (T-140).

### Fixed

- DSTU 4145 `scalar_multiply` returned a wrong result for scalars at/near the curve's own group
  order - reachable in-contract at exactly one boundary value (`k == n-1`). No forgery risk
  (confirmed via an independent Bouncy Castle cross-check), but a genuine correctness bug every
  `sign`/`verify` call went through. See `docs/DECISIONS.md` D-110.

### Changed

- Performance: DSTU 4145 `sign` ~2.6x faster, `verify` ~4.4x faster (cumulative) - bit-interleave
  GF(2^163) squaring and an Itoh-Tsujii addition-chain field inversion, plus a projective/Shamir's-
  trick fast path for `verify`'s public-scalar combine step. Narrows the gap to OpenSSL's
  `nistb163` from ~21-23x to ~5-8x slower. See `docs/DECISIONS.md` D-108/D-109, `docs/PERFORMANCE.md`.
- Kalyna: const-generic round functions close most of the block-cipher gap with the UAPKI reference
  (T-128); the GCM/GMAC field-multiply bottleneck closed via a 4-bit comb multiply (T-125);
  CMAC/GMAC/KW gain a cached-schedule API surface, XTS gains a faster `GF(2^m)` doubling
  (T-126/T-127).
- Kupyna gains a const-generic compression function (T-134); Strumok's keystream generation is
  batched/fixed-index (T-135).

### Notes

- No breaking changes in the public `crypto_*`/`hazmat` API surface. `uacrypt`'s on-disk
  `encrypt`/`decrypt` wire format was already changed pre-1.0 in a prior, unreleased state (the
  chunked `crypto_secretstream` format) - not part of this release specifically.
- **Language bindings (`bindings/`) and the C ABI crate (`crates/dstu-core-capi`) are not part of
  this release** - none of the eight bindings (Python/Node/Ruby/PHP/.NET/Java/Go/C++, all done as
  of 2026-08-03, `docs/bindings-strategy.md`) or the C ABI crate itself have ever shipped in a
  tagged GitHub Release; this file only records what actually releases (crates.io/GitHub Releases),
  not every landed change - per-binding status lives in `docs/TASKS.md`/`docs/bindings-strategy.md`
  instead.
- Still pre-1.0, not audited, and **not a claim of side-channel resistance**.

## [0.1.0] - 2026-07-26

First tagged release - GitHub Releases only (`docs/TASKS.md` T-18); not published to crates.io
(`docs/TASKS.md` T-17 stays separately gated on an explicit owner request). Everything below predates
this tag; there is no reconstructed per-commit history before it.

### Added

- `dstu-core`: `hazmat` primitives for all three in-scope DSTU algorithms - Kupyna (DSTU
  7564:2014, one-shot and streaming), Kalyna (DSTU 7624:2014, single-block encrypt/decrypt across
  all five key/block-size variants), and Strumok (DSTU 8845:2019, keystream generation).
- `dstu-core`: full DSTU 7624 mode-of-operation coverage over Kalyna - ECB, CBC, CFB, OFB, CTR,
  CMAC, KW, CCM, GCM/GMAC, and XTS.
- `dstu-core`: DSTU 4145-2002 digital signatures (`hazmat::dstu4145`, deterministic nonce
  derivation).
- `dstu-core`: libsodium-shaped high-level `crypto_*` frontend over the above -
  `crypto_secretbox`, `crypto_secretstream` (chunked/streaming AEAD), `crypto_generichash`,
  `crypto_auth`, `crypto_kdf`, `crypto_stream`, `crypto_sign`, `crypto_pwhash` (Argon2id, not a
  DSTU primitive), `randombytes`.
- `dstu-core`: `no_std`/`alloc`/`std` feature gating, plus an independent `small-tables` resource
  profile for constrained targets. Cross-compilation confirmed for `thumbv7em-none-eabihf`
  (STM32 Cortex-M) and `riscv32imc-unknown-none-elf` (ESP32-C3-class RISC-V).
- `uacrypt`: CLI binary over `dstu-core` - `keygen` (fresh 32-byte key from the OS CSPRNG),
  `encrypt`/`decrypt` (over `crypto_secretstream`, genuinely chunked disk I/O), `hash`
  (Kupyna-256), plus `hazmat`-scoped multi-variant tools (`kalyna-block`, `kalyna-ccm`,
  `kupyna-digest`, `strumok-crypt`). Plain-language `--help`/`-h` for every command, `--version`/
  `-V` at the top level.
- Official DSTU test vectors for Kalyna, Kupyna, and DSTU 4145; dual-oracle verification
  (Bouncy Castle Java/.NET harnesses) for Kalyna and Kupyna.

### Changed

- `uacrypt encrypt`/`decrypt`'s on-disk wire format changed twice pre-release: originally a
  single-shot `crypto_secretbox` blob (255-byte cap), then migrated to uncapped `crypto_secretbox`
  over Kalyna-GCM, then to the current genuinely chunked `crypto_secretstream` format. Each change
  is a breaking format change from the one before it - acceptable pre-1.0 and pre-publication, not
  covered by any compatibility guarantee.

### Notes

- Kalyna-alone AEAD mode-of-operation (D-05) and the Strumok test vectors (D-15) are provisional:
  adopted on corroborating evidence, not confirmed against the primary DSTU text. See
  `docs/SECURITY.md`/`docs/DECISIONS.md` for the full provisional-status caveats.
- No independent third-party security audit has been performed. `no_std` compiling is not a
  side-channel-resistance claim.
