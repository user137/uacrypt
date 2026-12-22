# dstu (C++ binding)

**Provisional — not published anywhere, not independently audited.** See the root project's
`docs/SECURITY.md` and `docs/DECISIONS.md` for the full threat model and per-construction status.
This binding wraps the full `dstu_core::crypto_*` surface as a thin, header-only RAII wrapper over
`crates/dstu-core-capi`'s C ABI (T-158, `docs/bindings-strategy.md` T-53, `docs/DECISIONS.md`
D-158) — build from source as shown below.

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `EncodeKeyLine` and `DecodeKeyLine` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

Like `bindings/dotnet`/`bindings/go`, `dstu` has no Cargo workspace of its own — there is no Rust
code here beyond what T-158 already builds. Header-only, C++17: `#include "dstu/dstu.hpp"` and
link against the prebuilt `dstu-core-capi` shared library (no CMake `FetchContent`-ing the Rust
side — D-158 point 3).

## Building

```sh
cargo build -p dstu-core-capi --release   # from the repo root - builds the native library this binding links against
cd bindings/cpp
cmake -S . -B build            # add -G "MinGW Makefiles" on a GNU-hosted Windows toolchain
cmake --build build --config Release
```

```cpp
#include "dstu/dstu.hpp"

dstu::SelfTest();  // re-verifies official KAT vectors against this exact compiled build - throws on failure

auto key = dstu::SecretboxKey::Generate();
auto sealed = key.Seal(std::vector<std::uint8_t>{/* ... */});
```

Errors are C++ exceptions, not return codes (`docs/cross-language-style-guide.md`'s "exception or
return code at module boundary" — this binding picks exceptions, matching `bindings/python`'s own
choice): `dstu::CryptoError` for a genuine crypto/data-integrity failure, `dstu::ArgumentError` for
a caller-input mistake this wrapper catches before ever calling into native code, both deriving
from `dstu::DstuException` (see `include/dstu/status.hpp`).

## Usage

See `examples/` for complete, runnable programs, and `tests/test_dstu.cpp` for the full
correctness/rejection/misuse suite each surface is verified against (D-64/D-65), including real
bidirectional `uacrypt` CLI interop.

| Type | Members | Notes |
|---|---|---|
| `SecretboxKey` | `Generate`, `FromBytes`, `Bytes`, `Seal`, `Open` | Single-message authenticated encryption. `examples/secretbox.cpp`. |
| `BoxSecretKey`, `BoxPublicKey` | `Generate`, `FromBytes`, `Bytes`, `PublicKey`, `Seal`, `Open` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `Seal`/`Open` hold the whole message in memory; `SecretStreamEncryptor::ForBox`/`SecretStreamDecryptor::ForBox` (`ForBox384`/`ForBox512` for the 384/512 types) write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples/box.cpp`. |
| `Box384SecretKey`, `Box384PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297) — distinct type, not interchangeable. `examples/box384.cpp`. |
| `Box512SecretKey`, `Box512PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204) — distinct type, not interchangeable. `examples/box512.cpp`. |
| `SecretstreamKey`, `SecretStreamEncryptor`, `SecretStreamDecryptor` | `Generate`, `FromBytes`, `Bytes` | Chunked streaming AEAD, over a caller-owned `std::ostream&`/`std::istream&` (never opened or closed by this wrapper). Wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). The destructor deliberately never emits the Final chunk — call `Finish()` explicitly on the success path; see the class doc comment and D-158 point 1. `examples/secretstream_file.cpp`. |
| `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamFileEncryptor`, `SecretStreamFileDecryptor` | `Header`, `IsFinalized`, `Push`, `Pull`; `BoxSeal`/`Box384Seal`/`Box512Seal`/`PassphraseSeal`, `Prefix`, `SealChunk`, `SealFinal`; `BoxOpen`/.../`PassphraseOpen`, `NextLen`, `Feed`, `Finish` | The chunk-level session and the stream-file codec under the two stream classes, for your own framing or I/O (public since T-335). Move-only. |
| `SigningKey`, `VerifyingKey` | `Generate`, `FromBytes`, `Bytes`, `Sign`, `SignDigest`, `VerifyingKey`, `Verify`, `VerifyDigest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples/sign.cpp`. |
| `SigningKey257`, `VerifyingKey257` | Same members as `SigningKey`/`VerifyingKey` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples/sign257.cpp`. |
| `SigningKey431`, `VerifyingKey431` | Same members as `SigningKey`/`VerifyingKey` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples/sign431.cpp`. |
| `EncodeKeyLine`, `DecodeKeyLine` | | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples/keys_and_files.cpp`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `HashPassword`, `VerifyPassword`, `DeriveKey`, `SecretStreamEncryptor::ForPassphrase`, `SecretStreamDecryptor::ForPassphrase` | `PwhashStrength::{kInteractive,kModerate,kSensitive}` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `DeriveKey` equals libsodium's `crypto_pwhash`. The `ForPassphrase` streams write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once, on the calling thread. `examples/password_hashing.cpp`. |
| `AuthKey` | `Generate`, `FromBytes`, `Bytes`, `Compute`, `Verify` | Keyed message authentication (Kupyna-KMAC). `examples/misc.cpp`. |
| `KdfMasterKey` | `Generate`, `FromBytes`, `Bytes`, `DeriveSubkey` | Deterministic subkey derivation. `examples/misc.cpp`. |
| `GenericHash256`, `GenericHash384`, `GenericHash512`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | `Update`, `Finalize` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples/misc.cpp`. |
| `StreamCipherKey` | `Generate`, `FromBytes`, `Bytes`, `Encrypt`, `Decrypt` | Strumok-256 keystream — **unauthenticated**, `Decrypt` never fails on tampered input. `examples/misc.cpp`. |
| `RandomBytes` | — | CSPRNG-backed random bytes. `examples/misc.cpp`. |
| — | `SelfTest`, `Memzero`, `CryptoError`, `ArgumentError`, `InternalError` | Runtime KAT self-check (T-161); the three error types every failure surfaces as (cross-language style guide principle 4) — see `include/dstu/status.hpp`. |

**Sizes and renames.** Every key, tag, header and overhead size is a `k...` constant named as in the
shared [API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)
(`kSecretboxKeyBytes`, `kBoxSealStreamPrefixBytes`, `kPwhashSaltBytes`, ...). `Selftest()`,
`Box*SecretKey::Public()` and `SigningKey*::Verifying()` are now `SelfTest()`, `PublicKey()` and
`VerifyingKey()`; the old names are gone since 0.7.0. A secretstream
state used after its `Final` chunk, or any object used after it was moved from, throws `ArgumentError`.

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: `SigningKey::Generate`/`FromBytes` and `VerifyingKey::FromBytes` are `[[deprecated]]`. Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `dstu::kSignClassicalSecurityBits`, `kSign257…`, `kSign431…`, `kBox…`, `kBox384…` and `kBox512ClassicalSecurityBits` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
cargo build -p dstu-core-capi -p uacrypt --release   # from the repo root - the secretstream/uacrypt interop test needs uacrypt too
cd bindings/cpp
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build --output-on-failure -C Release
```

Or via the project's own cross-platform QA entry point: `cargo xtask cpp` (from the repo root) —
builds `dstu-core-capi`+`uacrypt`, configures, builds, and runs `ctest`.

## Static analysis

`cargo xtask cpp-tidy` (clang-tidy: `bugprone-*`/`performance-*`/`clang-analyzer-*`, see
`.clang-tidy`) and `cargo xtask cpp-cppcheck` (cppcheck: `warning`/`performance`/`portability`) —
two independently-engined analyzers over this binding's own headers/tests/examples, a real required
CI gate (`bindings-cpp.yml`'s `static-analysis` job, Linux-only), not advisory (T-208). Needs
`clang-tidy`/`cppcheck` on `PATH` (`apt install clang-tidy cppcheck` on Debian/Ubuntu); both
commands skip cleanly with an install hint if the tool isn't found.

`cargo xtask cpp` also configures with `-DDSTU_CORE_CPP_WARNINGS_AS_ERRORS=ON`, so a compiler
warning (`-Wall -Wextra`, `/W3`) in the binding's own tests or examples fails the build (T-336).
The option is OFF by default: it never reaches a project that consumes these headers.

## Examples

```sh
cmake --build build --config Release   # builds tests/ and examples/ together
./build/dstu_core_cpp_example_secretbox
./build/dstu_core_cpp_example_box
./build/dstu_core_cpp_example_secretstream_file
./build/dstu_core_cpp_example_sign
./build/dstu_core_cpp_example_password_hashing
./build/dstu_core_cpp_example_misc
```
