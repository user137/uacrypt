# dstu (Go binding)

**Provisional — not published as a versioned, tagged Go module, not independently audited.** See
the root project's `docs/SECURITY.md` and `docs/DECISIONS.md` for the full threat model and
per-construction status. This binding wraps the full `dstu_core::crypto_*` surface via `cgo` over
`crates/dstu-core-capi`'s C ABI (T-158, `docs/bindings-strategy.md` T-163, `docs/DECISIONS.md`
D-155) — build from source as shown below.

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `EncodeKeyLine` and `DecodeKeyLine` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

Like `bindings/dotnet`/`bindings/java`, `dstu` has no Cargo workspace of its own — there is no Rust
code here beyond what T-158 already builds. **Unlike every other binding in this project, this one
is repo-relative by construction, not a standalone package a consumer can `go get` on its own**:
the `#cgo LDFLAGS` directive in `dstu/dstu.go` points at `${SRCDIR}/../../../target/release`, so
`bindings/go` only builds from inside a checkout of this repository, with `dstu-core-capi` already
built there. A real, independently-installable package would need the native library packaged and
located a different way (T-164 territory — see `docs/bindings-strategy.md`'s "Publishing" section
for the same gate every other binding's registry step already sits behind).

## Building

```sh
cargo build -p dstu-core-capi --release   # from the repo root - builds the native library this binding links against
cd bindings/go
go build ./...
```

On Windows, `cgo` needs a MinGW-w64 `gcc` toolchain (it cannot link against an MSVC-built import
library) — see `docs/DECISIONS.md` D-155 for the exact `-Wl,-Bstatic ... -lws2_32 -luserenv
-lntdll` flags this required, found by actually linking, not assumed; Rust 1.100 added
`-lsynchronization` (D-266).

```go
import (
    "fmt"

    "github.com/user137/uacrypt/bindings/go/dstu"
)

if err := dstu.SelfTest(); err != nil {
    // re-verifies official KAT vectors against this exact compiled build
    panic(err)
}

key, err := dstu.GenerateSecretboxKey()
if err != nil {
    panic(err)
}
defer key.Close()
sealed, err := key.Seal([]byte("a message worth protecting"))
if err != nil {
    panic(err)
}
fmt.Println(len(sealed))
```

## Usage

See `examples/` for complete, runnable programs, and `dstu/*_test.go` for the full
correctness/rejection/misuse suite each surface is verified against (D-64/D-65).

| Type | Members | Notes |
|---|---|---|
| `SecretboxKey` | `GenerateSecretboxKey`, `SecretboxKeyFromBytes`, `Bytes`, `Seal`, `Open` | Single-message authenticated encryption. `examples secretbox`. |
| `BoxSecretKey`, `BoxPublicKey` | `GenerateBoxSecretKey`, `BoxSecretKeyFromBytes`, `BoxPublicKeyFromBytes`, `Bytes`, `PublicKey`, `Seal`, `Open` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `Seal`/`Open` hold the whole message in memory; `NewBoxEncryptWriter`/`NewBoxDecryptReader` (`NewBox384...`/`NewBox512...` for the 384/512 types) write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples box`. |
| `Box384SecretKey`, `Box384PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297) — distinct type, not interchangeable. `examples box384`. |
| `Box512SecretKey`, `Box512PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204) — distinct type, not interchangeable. `examples box512`. |
| `SecretstreamKey`, `SecretStreamEncryptWriter`, `SecretStreamDecryptReader` | `GenerateSecretstreamKey`, `SecretstreamKeyFromBytes`, `Bytes` | Chunked streaming AEAD, `io.Writer`/`io.Reader`-shaped. Wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `Close()` deliberately never emits the Final chunk — call `Complete()` explicitly on the success path; see the type doc comment. `examples secretstream-file`. |
| `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamFileEncryptor`, `SecretStreamFileDecryptor` | `NewSecretStreamPushState`, `Header`, `IsFinalized`, `Push`, `NewSecretStreamPullState`, `Pull`; `NewSecretStreamFileEncryptor`(`BoxSeal`/`Box384Seal`/`Box512Seal`/`PassphraseSeal`), `Prefix`, `SealChunk`, `SealFinal`; `NewSecretStreamFileDecryptor`(`BoxOpen`/.../`PassphraseOpen`), `NextLen`, `Feed`, `Finish` | The chunk-level session and the stream-file codec under the writer/reader, for your own framing or I/O (public since T-335). |
| `SigningKey`, `VerifyingKey` | `GenerateSigningKey`, `SigningKeyFromBytes`, `Bytes`, `Sign`, `SignDigest`, `Verify`, `VerifyDigest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples sign`. |
| `SigningKey257`, `VerifyingKey257` | Same members as `SigningKey`/`VerifyingKey` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign257`. |
| `SigningKey431`, `VerifyingKey431` | Same members as `SigningKey`/`VerifyingKey` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign431`. |
| `EncodeKeyLine`, `DecodeKeyLine` | | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples keys-and-files`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `HashPassword`, `VerifyPassword`, `DeriveKey`, `NewPassphraseEncryptWriter`, `NewPassphraseDecryptReader` | `PwhashInteractive`/`PwhashModerate`/`PwhashSensitive` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `DeriveKey` equals libsodium's `crypto_pwhash`. The passphrase writer/reader write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once, on the calling goroutine. `examples password-hashing`. |
| `AuthKey` | `GenerateAuthKey`, `AuthKeyFromBytes`, `Bytes`, `Compute`, `Verify` | Keyed message authentication (Kupyna-KMAC). `examples misc`. |
| `KdfMasterKey` | `GenerateKdfMasterKey`, `KdfMasterKeyFromBytes`, `Bytes`, `DeriveSubkey` | Deterministic subkey derivation. `examples misc`. |
| `GenericHash256`, `GenericHash384`, `GenericHash512`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | `Update`, `Finalize` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples misc`. |
| `StreamCipherKey` | `GenerateStreamCipherKey`, `StreamCipherKeyFromBytes`, `Bytes`, `Encrypt`, `Decrypt` | Strumok-256 keystream — **unauthenticated**, `Decrypt` never fails on tampered input. `examples misc`. |
| `RandomBytes` | — | CSPRNG-backed random bytes. `examples misc`. |
| — | `SelfTest`, `CryptoError`, `ArgumentError`, `InternalError` | Runtime KAT self-check (T-161); the three error types every failure surfaces as (cross-language style guide principle 4) — see `dstu/status.go`. |

**Sizes and renames.** Every key, tag, header and overhead size is an exported constant named as in
the shared [API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)
(`SecretboxKeyBytes`, `BoxSealStreamPrefixBytes`, `SecretstreamMaxRecordBytes`, ...). `Selftest`
is now `SelfTest`; the old name is gone since 0.7.0. A use after
`Close`, or a secretstream state used after its `TagFinal` chunk, is an `*ArgumentError`:
returned, or raised as a panic by the methods that return no error (`Bytes`, `Sign`, `Compute`).

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: `SigningKey`, `VerifyingKey` and their constructors carry a `Deprecated:` doc paragraph (flagged by gopls and staticcheck). Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `SignClassicalSecurityBits`, `Sign257…`, `Sign431…`, `Box…`, `Box384…` and `Box512ClassicalSecurityBits` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
cargo build -p uacrypt --release   # from the repo root - the secretstream/uacrypt interop test needs this
cd bindings/go
go test ./...
```

Or via the project's own cross-platform QA entry point: `cargo xtask go` (from the repo root) —
builds `dstu-core-capi`, runs `gofmt -l` (fails on any unformatted file), `go vet`, `staticcheck`
(pinned, `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...`, T-336), `go test`.

## Examples

```sh
cd bindings/go/examples
go run . secretbox
go run . box
go run . secretstream-file
go run . sign257
go run . password-hashing
go run . misc
```
