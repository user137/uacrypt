# dstu-core (Python bindings)

**Not independently audited.** See the root project's `docs/SECURITY.md` and `docs/DECISIONS.md`
for the full threat model and per-construction status. This binding wraps the full
`dstu_core::crypto_*` surface (`docs/bindings-strategy.md` T-49).

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `key_line_encode` and `key_line_decode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

## Installing

```sh
pip install dstu-core
python -c "import dstu_core; dstu_core.self_test()"
```

Prebuilt wheels for Python 3.9 or newer on Windows x64, macOS on Apple Silicon, and Linux on x64
and ARM64 (such as a 64-bit Raspberry Pi), both glibc 2.17+ and Alpine (musl 1.2+). On any other
platform, such as an Intel Mac, `pip` builds the source package, which needs a
[Rust toolchain](https://rustup.rs), 1.87 or newer.

## Building from source (contributors)

```sh
python -m venv .venv
source .venv/bin/activate        # or .venv\Scripts\activate on Windows
pip install maturin
maturin develop --release
python -c "import dstu_core; dstu_core.self_test()"
```

`pyo3` needs a real Python interpreter to link against at build time. Plain `python`/`python3` may
not be enough to find one — on Windows in particular, those names can resolve to non-functional
Microsoft Store alias stubs instead of a real install. If `cargo build`/`maturin develop` fails to
find (or finds the wrong) Python, point it at one explicitly:

```sh
export PYO3_PYTHON=/path/to/a/real/python3   # POSIX
$env:PYO3_PYTHON = "C:\path\to\python.exe"   # PowerShell
```

`maturin develop` builds the Rust extension and installs it into the active virtualenv as an
editable package. `dstu_core.self_test()` re-runs `dstu_core::selftest::run()` (`docs/TASKS.md`
T-161) against the exact compiled build and raises `RuntimeError` if anything official-vector-level
is wrong — the first thing to run after any build to confirm it actually works, not just compiled.

This crate is its own Cargo workspace, separate from the repo root (`docs/DECISIONS.md` D-119) —
build/test it from inside this directory, not from the repo root.

## Usage

Every function/class below lives directly on the `dstu_core` module (no submodules). See
`examples/` for complete, runnable scripts, and `tests/` for the full correctness/rejection/misuse
suite each one is verified against (D-64/D-65).

```python
import dstu_core as d

key = d.secretbox_keygen()
sealed = d.secretbox_seal(key, b"a message worth protecting")
assert d.secretbox_open(key, sealed) == b"a message worth protecting"
```

| Module | Functions/classes | Notes |
|---|---|---|
| `crypto_secretbox` | `secretbox_keygen`, `secretbox_seal`, `secretbox_open` | Single-message authenticated encryption. `examples/secretbox.py`. |
| `crypto_box` | `box_keygen`, `box_public_key`, `box_seal`, `box_open`, `SecretStreamEncryptor.for_box`, `SecretStreamDecryptor.for_box` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `box_seal`/`box_open` hold the whole message in memory; the file-like `SecretStreamEncryptor.for_box`/`SecretStreamDecryptor.for_box` write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples/box.py`. |
| `crypto_box384` | `box384_keygen`, `box384_public_key`, `box384_seal`, `box384_open`, `SecretStreamEncryptor.for_box384`, `SecretStreamDecryptor.for_box384` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297). `examples/box384.py`. |
| `crypto_box512` | `box512_keygen`, `box512_public_key`, `box512_seal`, `box512_open`, `SecretStreamEncryptor.for_box512`, `SecretStreamDecryptor.for_box512` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204). `examples/box512.py`. |
| `crypto_secretstream` | `secretstream_keygen`, `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamEncryptor`, `SecretStreamDecryptor` | Chunked streaming AEAD. The file-like `SecretStreamEncryptor`/`SecretStreamDecryptor` wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `examples/secretstream_file.py`. The codec under them, `SecretStreamFileEncryptor`/`SecretStreamFileDecryptor` (`prefix`, `seal_chunk`, `seal_final`; `next_len`, `feed`, `finish`), is public for your own I/O (T-335). |
| `crypto_sign` | `sign_keygen`, `sign_verifying_key`, `sign_message`, `sign_verify` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples/sign.py`. |
| `crypto_sign257` | `sign257_keygen`, `sign257_verifying_key`, `sign257_message`, `sign257_verify` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). `examples/sign257.py`. |
| `crypto_sign431` | `sign431_keygen`, `sign431_verifying_key`, `sign431_message`, `sign431_verify` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. `examples/sign431.py`. |
| `key_line` | `key_line_encode`, `key_line_decode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples/keys_and_files.py`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `crypto_pwhash` | `pwhash_hash_password`, `pwhash_verify_password`, `pwhash_derive_key`, `PWHASH_INTERACTIVE`/`PWHASH_MODERATE`/`PWHASH_SENSITIVE`, `SecretStreamEncryptor.for_passphrase`, `SecretStreamDecryptor.for_passphrase` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `pwhash_derive_key` equals libsodium's `crypto_pwhash`. `SecretStreamEncryptor.for_passphrase`/`SecretStreamDecryptor.for_passphrase` write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once. `examples/password_hashing.py`. |
| `crypto_auth` | `auth_keygen`, `auth`, `auth_verify` | Keyed message authentication (Kupyna-KMAC). `examples/misc.py`. |
| `crypto_kdf` | `kdf_keygen`, `kdf_derive_subkey` | Deterministic subkey derivation. `examples/misc.py`. |
| `crypto_generichash` | `generichash_hash256`, `generichash_hash384`, `generichash_hash512`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples/misc.py`. |
| `crypto_stream` | `stream_keygen`, `stream_encrypt`, `stream_decrypt` | Strumok-256 keystream — **unauthenticated**, `stream_decrypt` never fails on tampered input. `examples/misc.py`. |
| `randombytes` | `randombytes_buf` | CSPRNG-backed random bytes. `examples/misc.py`. |
| — | `self_test`, `DstuError` | Runtime KAT self-check (T-161); the one exception type every crypto-operation failure raises. |

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: the four `sign_*` functions emit `DeprecationWarning`. Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `SIGN_CLASSICAL_SECURITY_BITS`, `SIGN257_…`, `SIGN431_…`, `BOX_…`, `BOX384_…` and `BOX512_CLASSICAL_SECURITY_BITS` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
pip install pytest ruff mypy
pytest
ruff check .
ruff format --check .
python -m mypy.stubtest dstu_core._dstu_core
python -m mypy
```

The package ships type hints (`py.typed`, `_dstu_core.pyi`); `mypy.stubtest` checks the stub's
names and signatures against the compiled module; its types are kept by hand.

`cargo build -p uacrypt --release` (from the repo root) first if you want
`tests/test_secretstream.py`'s live `uacrypt` CLI interop test to actually run instead of skipping.
`cargo xtask python` (from the repo root) runs this whole sequence, including that build step, in
one command.
