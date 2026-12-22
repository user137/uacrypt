# dstu-core (Ruby bindings)

**Pre-1.0. Not independently audited.** See the root project's `docs/SECURITY.md` and
`docs/DECISIONS.md` for the full threat model and per-construction status. This binding wraps the
full `dstu_core::crypto_*` surface (`docs/bindings-strategy.md` T-160).

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `DstuCore.key_line_encode` and `DstuCore.key_line_decode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

## Installing

```sh
gem install dstu_core
```

```ruby
require "dstu_core"
DstuCore.self_test
```

Prebuilt gems for Ruby 3.1-3.4 on Windows x64 (RubyInstaller, UCRT), Linux x64 and arm64, and
macOS on Apple Silicon. On any other platform there is no prebuilt gem yet: build from source
below.

## Building from source (contributors)

```sh
gem install bundler
bundle install
bundle exec rake compile
ruby -Ilib -e 'require "dstu_core"; DstuCore.self_test'
```

`magnus`/`rb_sys` need a matching Ruby + C toolchain to build the native extension — a real
`gcc`/`clang` install, not just Ruby itself. On Windows specifically, install the **DevKit**
variant of Ruby (bundles a matching MSYS2/mingw-w64-ucrt toolchain — a plain Ruby install has no
compiler wired up at all):

```
winget install --id RubyInstallerTeam.RubyWithDevKit.3.3 --exact
```

`rb-sys`'s `bindgen` step also needs a `libclang` that matches Ruby's own mingw-ucrt target — a
generic pre-existing Windows LLVM install parses Ruby's headers incorrectly. Install the matching
MSYS2 package and point `LIBCLANG_PATH` at it:

```
pacman -S --needed mingw-w64-ucrt-x86_64-clang   # via `ridk` or an MSYS2 shell
export LIBCLANG_PATH="/path/to/msys64/ucrt64/bin"
```

`bundle exec rake compile` builds the Rust extension and copies it into `lib/dstu_core/`.
`DstuCore.self_test` re-runs `dstu_core::selftest::run()` (`docs/TASKS.md` T-161) against the
exact compiled build and raises `DstuCore::Error` if anything official-vector-level is wrong — the
first thing to run after any build to confirm it actually works, not just compiled.

This crate is its own Cargo workspace, split across `Cargo.toml` (the workspace root) and
`ext/dstu_core_rb/Cargo.toml` (the actual crate) — separate from the repo root
(`docs/DECISIONS.md` D-119) — build/test it from inside this directory, not from the repo root.
A **source** install (the steps above) needs this repo's own `crates/dstu-core` alongside it, since
`ext/dstu_core_rb/Cargo.toml` depends on it by relative path — it cannot install standalone outside
this repo. `rake native gem` instead builds a precompiled, platform-tagged gem that ships the
compiled extension directly and installs anywhere (see `docs/DECISIONS.md` D-136).

## Usage

Every method/class below lives directly on the `DstuCore` module (no further nesting). Every
`String` this binding touches is binary (`ASCII-8BIT`) — `.b`/`force_encoding("BINARY")` a UTF-8
string before comparing it against a decrypted result. See `examples/` for complete, runnable
scripts, and `spec/` for the full correctness/rejection/misuse suite each one is verified against
(D-64/D-65).

```ruby
require "dstu_core"

key = DstuCore.secretbox_keygen
sealed = DstuCore.secretbox_seal(key, "a message worth protecting")
raise unless DstuCore.secretbox_open(key, sealed) == "a message worth protecting"
```

| Module | Methods/classes | Notes |
|---|---|---|
| `crypto_secretbox` | `secretbox_keygen`, `secretbox_seal`, `secretbox_open` | Single-message authenticated encryption. `examples/secretbox.rb`. |
| `crypto_box` | `box_keygen`, `box_public_key`, `box_seal`, `box_open`, `SecretStreamEncryptor.for_box`, `SecretStreamDecryptor.for_box` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `box_seal`/`box_open` hold the whole message in memory; `SecretStreamEncryptor.for_box`/`SecretStreamDecryptor.for_box` (and the 384/512 factories) write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples/box.rb`. |
| `crypto_box384` | `box384_keygen`, `box384_public_key`, `box384_seal`, `box384_open`, `SecretStreamEncryptor.for_box384`, `SecretStreamDecryptor.for_box384` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297). `examples/box384.rb`. |
| `crypto_box512` | `box512_keygen`, `box512_public_key`, `box512_seal`, `box512_open`, `SecretStreamEncryptor.for_box512`, `SecretStreamDecryptor.for_box512` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204). `examples/box512.rb`. |
| `crypto_secretstream` | `secretstream_keygen`, `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamEncryptor`, `SecretStreamDecryptor` | Chunked streaming AEAD. `SecretStreamEncryptor`/`SecretStreamDecryptor` (modeled on stdlib's own `Zlib::GzipWriter`/`GzipReader`) wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `examples/secretstream_file.rb`. The codec under them, `SecretStreamFileEncryptor`/`SecretStreamFileDecryptor` (`prefix`, `seal_chunk`, `seal_final`; `next_len`, `feed`, `finish`), is public for your own I/O (T-335). |
| `crypto_sign` | `sign_keygen`, `sign_verifying_key`, `sign_message`, `sign_verify`, `sign_digest`, `sign_verify_digest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples/sign.rb`. |
| `crypto_sign257` | `sign257_keygen`, `sign257_verifying_key`, `sign257_message`, `sign257_verify`, `sign257_digest`, `sign257_verify_digest` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). `examples/sign257.rb`. |
| `crypto_sign431` | `sign431_keygen`, `sign431_verifying_key`, `sign431_message`, `sign431_verify`, `sign431_digest`, `sign431_verify_digest` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. `examples/sign431.rb`. |
| `key_line` | `DstuCore.key_line_encode`, `DstuCore.key_line_decode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples/keys_and_files.rb`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `crypto_pwhash` | `pwhash_hash_password`, `pwhash_verify_password`, `pwhash_derive_key`, `PWHASH_INTERACTIVE`/`PWHASH_MODERATE`/`PWHASH_SENSITIVE`, `SecretStreamEncryptor.for_passphrase`, `SecretStreamDecryptor.for_passphrase` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `pwhash_derive_key` equals libsodium's `crypto_pwhash`. `SecretStreamEncryptor.for_passphrase`/`SecretStreamDecryptor.for_passphrase` write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once. `examples/password_hashing.rb`. |
| `crypto_auth` | `auth_keygen`, `auth`, `auth_verify` | Keyed message authentication (Kupyna-KMAC). `examples/misc.rb`. |
| `crypto_kdf` | `kdf_keygen`, `kdf_derive_subkey` | Deterministic subkey derivation. `examples/misc.rb`. |
| `crypto_generichash` | `generichash_hash256`, `generichash_hash384`, `generichash_hash512`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples/misc.rb`. |
| `crypto_stream` | `stream_keygen`, `stream_encrypt`, `stream_decrypt` | Strumok-256 keystream — **unauthenticated**, `stream_decrypt` never fails on tampered input. `examples/misc.rb`. |
| `randombytes` | `randombytes_buf` | CSPRNG-backed random bytes. `examples/misc.rb`. |
| — | `self_test`, `DstuCore::Error` | Runtime KAT self-check (T-161); the one exception class every crypto-operation failure raises (`ArgumentError` covers caller-input mistakes like a wrong-length key instead). |

**Sizes and old names.** Every key, tag, header and overhead size is a `DstuCore` constant named as in
the shared API spec (`SECRETBOX_KEY_BYTES`, `BOX_PUBLIC_KEY_BYTES`, `PWHASH_SALT_BYTES`, ...;
[API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)). The names from before it (`kupyna256`/`kupyna512`, `PWHASH_SALTBYTES`,
`SECRETSTREAM_AUTH_TAG_BYTES`, `SecretStreamWriter`/`Reader`, `BoxWriter`, `PassphraseReader` and the
like) are gone since 0.7.0.

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: the six `sign_*` methods warn in Ruby's `:deprecated` category (shown with `ruby -W:deprecated`). Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `DstuCore::SIGN_CLASSICAL_SECURITY_BITS`, `SIGN257_…`, `SIGN431_…`, `BOX_…`, `BOX384_…` and `BOX512_CLASSICAL_SECURITY_BITS` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
bundle exec rubocop
bundle exec rspec
```

`cargo build -p uacrypt --release` (from the repo root) first if you want
`spec/secretstream_spec.rb`'s live `uacrypt` CLI interop test to actually run instead of being
`skip`ped. `cargo xtask ruby` (from the repo root) runs this whole sequence, including that build
step and `rake compile`, in one command.
