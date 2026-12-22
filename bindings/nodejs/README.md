# dstu-core (Node.js bindings)

**Not independently audited.** See the root project's `docs/SECURITY.md` and `docs/DECISIONS.md`
for the full threat model and per-construction status. This binding wraps the full
`dstu_core::crypto_*` surface (`docs/bindings-strategy.md` T-50).

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `keyLineEncode` and `keyLineDecode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

## Installing

```sh
npm install dstu-core
node -e "require('dstu-core').selfTest()"
```

Prebuilt for Node.js 18 or newer on Windows x64, Linux x64 and arm64 (glibc), and macOS on Apple
Silicon. Other platforms (Intel Mac, Alpine/musl) have no prebuilt addon yet: build from source
below.

## Building from source (contributors)

```sh
npm install
npm run build
node -e "require('./js/index.js').selfTest()"
```

`npm run build` (`napi build native --platform --release`) compiles the Rust addon and generates
`native/index.js`/`native/index.d.ts`/the platform-specific `*.node` binary — all gitignored,
regenerated fresh every build (never hand-edited or committed). `js/index.js` is the hand-written
public entry point: every native export re-exported as-is, plus the idiomatic
`stream.Transform`-based `SecretStreamEncryptor`/`SecretStreamDecryptor` (D-118) built in pure JS on
top of them.

`selfTest()` re-runs `dstu_core::selftest::run()` (`docs/TASKS.md` T-161) against the exact
compiled build and throws if anything official-vector-level is wrong — the first thing to run
after any build to confirm it actually works, not just compiled.

This crate is its own Cargo workspace, separate from the repo root (`docs/DECISIONS.md` D-119) —
build/test it from inside this directory, not from the repo root. On Windows, `napi-build`'s
`gnu`-host path needs a real `libnode.dll` that no prebuilt Node.js distribution ships — if your
own Rust toolchain defaults to a `-gnu` host (uncommon, but possible), switch to an MSVC toolchain
for this directory specifically: `rustup override set stable-x86_64-pc-windows-msvc` (see
`docs/DECISIONS.md` D-125/D-130 for why this is a machine-local fix, not something committed here).

## Usage

Every function/class below is a named export of `require('dstu-core')` (`require('../js/index.js')`
from inside this repo). See `examples/` for complete, runnable scripts, and `test/` for the full
correctness/rejection/misuse suite each one is verified against (D-64/D-65).

```js
const dstu = require('dstu-core');

const key = dstu.secretboxKeygen();
const sealed = dstu.secretboxSeal(key, Buffer.from('a message worth protecting'));
console.log(dstu.secretboxOpen(key, sealed).toString()); // "a message worth protecting"
```

| Module | Functions/classes | Notes |
|---|---|---|
| `crypto_secretbox` | `secretboxKeygen`, `secretboxSeal`, `secretboxOpen` | Single-message authenticated encryption. `examples/secretbox.js`. |
| `crypto_box` | `boxKeygen`, `boxPublicKey`, `boxSeal`, `boxOpen`, `SecretStreamEncryptor.forBox`, `SecretStreamDecryptor.forBox` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `boxSeal`/`boxOpen` hold the whole message in memory; the `stream.Transform` `SecretStreamEncryptor.forBox`/`SecretStreamDecryptor.forBox` write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples/box.js`. |
| `crypto_box384` | `box384Keygen`, `box384PublicKey`, `box384Seal`, `box384Open`, `SecretStreamEncryptor.forBox384`, `SecretStreamDecryptor.forBox384` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297). `examples/box384.js`. |
| `crypto_box512` | `box512Keygen`, `box512PublicKey`, `box512Seal`, `box512Open`, `SecretStreamEncryptor.forBox512`, `SecretStreamDecryptor.forBox512` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204). `examples/box512.js`. |
| `crypto_secretstream` | `secretstreamKeygen`, `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamEncryptor`, `SecretStreamDecryptor` | Chunked streaming AEAD. The `stream.Transform` `SecretStreamEncryptor`/`SecretStreamDecryptor` wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `examples/secretstream-file.js`. The codec under them, `SecretStreamFileEncryptor`/`SecretStreamFileDecryptor` (`prefix`, `sealChunk`, `sealFinal`; `nextLen`, `feed`, `finish`), is public for your own I/O (T-335). |
| `crypto_sign` | `signKeygen`, `signVerifyingKey`, `signMessage`, `signVerify` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples/sign.js`. |
| `crypto_sign257` | `sign257Keygen`, `sign257VerifyingKey`, `sign257Message`, `sign257Verify` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). `examples/sign257.js`. |
| `crypto_sign431` | `sign431Keygen`, `sign431VerifyingKey`, `sign431Message`, `sign431Verify` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. `examples/sign431.js`. |
| `key_line` | `keyLineEncode`, `keyLineDecode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples/keys-and-files.js`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `crypto_pwhash` | `pwhashHashPassword`, `pwhashVerifyPassword`, `pwhashDeriveKey`, `PWHASH_INTERACTIVE`/`PWHASH_MODERATE`/`PWHASH_SENSITIVE`, `SecretStreamEncryptor.forPassphrase`, `SecretStreamDecryptor.forPassphrase` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `pwhashDeriveKey` equals libsodium's `crypto_pwhash`. `SecretStreamEncryptor.forPassphrase`/`SecretStreamDecryptor.forPassphrase` write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once, synchronously on the calling thread like `pwhashHashPassword`. `examples/password-hashing.js`. |
| `crypto_auth` | `authKeygen`, `auth`, `authVerify` | Keyed message authentication (Kupyna-KMAC). `examples/misc.js`. |
| `crypto_kdf` | `kdfKeygen`, `kdfDeriveSubkey` | Deterministic subkey derivation. `subkeyId` is a plain non-negative `number`, not `BigInt`. `examples/misc.js`. |
| `crypto_generichash` | `generichashHash256`, `generichashHash384`, `generichashHash512`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples/misc.js`. |
| `crypto_stream` | `streamKeygen`, `streamEncrypt`, `streamDecrypt` | Strumok-256 keystream — **unauthenticated**, `streamDecrypt` never fails on tampered input. `examples/misc.js`. |
| `randombytes` | `randombytesBuf` | CSPRNG-backed random bytes. `examples/misc.js`. |
| — | `selfTest` | Runtime KAT self-check (T-161). Every failure throws an `Error` whose `code` names its category: `ERR_DSTU_ARGUMENT` (a wrong-length key or another bad argument), `ERR_DSTU_CRYPTO` (a failed check: tampered data, wrong key) or `ERR_DSTU_STATE` (a call the object no longer allows, such as a hasher used after `finalize`); see `docs/api-spec.md`. |

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: the four `sign*` functions are marked `@deprecated` in the TypeScript typings. Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `SIGN_CLASSICAL_SECURITY_BITS`, `SIGN257_…`, `SIGN431_…`, `BOX_…`, `BOX384_…` and `BOX512_CLASSICAL_SECURITY_BITS` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
node --test
```

`cargo build -p uacrypt --release` (from the repo root) first if you want
`test/secretstream.test.js`'s live `uacrypt` CLI interop test to actually run instead of skipping.
`cargo xtask nodejs` (from the repo root) runs this whole sequence, including that build step, in
one command.

## Static analysis

`npm run lint` (ESLint, `@eslint/js` recommended rules - `eslint.config.js`) over `js/`/`test/`/
`examples/`, not `native/` (napi-rs-generated, never hand-edited). A real required CI step
(`bindings-nodejs.yml`), and part of `cargo xtask nodejs` (T-208). The same script then runs `tsc --strict`
on `typecheck/consumer.ts`, which calls the API through the shipped typings, so a typing that
drifts from real use fails the build (T-336).
