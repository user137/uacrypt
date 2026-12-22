# DstuCore (.NET binding)

**Provisional — not published to NuGet.org, not independently audited.** See the root project's
`docs/SECURITY.md` and `docs/DECISIONS.md` for the full threat model and per-construction status.
This binding P/Invokes the full `dstu_core::crypto_*` surface via `crates/dstu-core-capi`'s C ABI
(T-158, `docs/bindings-strategy.md` T-52) — build from source as shown below.

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `KeyLine.Encode` and `KeyLine.Decode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

Unlike the Python/Node/Ruby/PHP bindings, `DstuCore` has no Cargo workspace of its own — there is
no Rust code here beyond what T-158 already builds. This project is pure C#, P/Invoking into the
already-built `dstu_core_capi` shared library.

## Building

```sh
cargo build -p dstu-core-capi --release   # from the repo root - builds the native library this binding P/Invokes
cd bindings/dotnet
dotnet build DstuCore/DstuCore.csproj
```

`Directory.Build.props` in this directory copies whichever platform's `dstu_core_capi.{dll,so,dylib}`
exists under the repo's `target/release/` into every project's own build output automatically —
`dotnet build`/`dotnet test`/`dotnet run` all find the native library with no manual copy step or
`PATH`/`LD_LIBRARY_PATH` change.

```csharp
using DstuCore;

SelfTest.Run(); // re-verifies official KAT vectors against this exact compiled build, throws on any mismatch

using var key = SecretboxKey.Generate();
var sealedMessage = key.Seal("a message worth protecting"u8.ToArray());
var plaintext = key.Open(sealedMessage);
```

## Usage

See `examples/` for complete, runnable programs, and `DstuCore.Tests/` for the full
correctness/rejection/misuse suite each surface is verified against (D-64/D-65).

| Type | Members | Notes |
|---|---|---|
| `SecretboxKey` | `Generate`, `FromBytes`, `ToBytes`, `Seal`, `Open` | Single-message authenticated encryption. `examples secretbox`. |
| `BoxSecretKey`, `BoxPublicKey` | `Generate`, `FromBytes`, `ToBytes`, `PublicKey`, `Seal`, `Open` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `Seal`/`Open` hold the whole message in memory; `SecretStreamEncryptStream.ForBox`/`SecretStreamDecryptStream.ForBox` (`ForBox384`/`ForBox512` for the 384/512 types) write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do. `examples box`. |
| `Box384SecretKey`, `Box384PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297) — distinct type, not interchangeable. `examples box384`. |
| `Box512SecretKey`, `Box512PublicKey` | Same members as `BoxSecretKey`/`BoxPublicKey` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204) — distinct type, not interchangeable. `examples box512`. |
| `SecretstreamKey`, `SecretStreamEncryptStream`, `SecretStreamDecryptStream` | `Generate`, `FromBytes`, `ToBytes` | Chunked streaming AEAD, `Stream`-derived (matches `CryptoStream`/`GZipStream`'s own shape). Wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `Dispose()` deliberately never emits the final chunk — call `Complete()` explicitly on the success path; see the class doc comment. `examples secretstream-file`. |
| `SecretStreamPushState`, `SecretStreamPullState`, `SecretStreamFileEncryptor`, `SecretStreamFileDecryptor` | `Header`, `IsFinalized`, `Push`, `Pull`; `BoxSeal`/`Box384Seal`/`Box512Seal`/`PassphraseSeal`, `Prefix`, `SealChunk`, `SealFinal`; `BoxOpen`/.../`PassphraseOpen`, `NextLen`, `Feed`, `Finish` | The chunk-level session and the stream-file codec under the two `Stream` classes, for your own framing or I/O (public since T-335). |
| `SigningKey`, `VerifyingKey` | `Generate`, `FromBytes`, `ToBytes`, `Sign`, `SignDigest`, `Verify`, `VerifyDigest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples sign`. |
| `SigningKey257`, `VerifyingKey257` | Same members as `SigningKey`/`VerifyingKey` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign257`. |
| `SigningKey431`, `VerifyingKey431` | Same members as `SigningKey`/`VerifyingKey` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. Distinct type, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign431`. |
| `KeyLine` | `Encode`, `Decode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples keys-and-files`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `Pwhash` | `HashPassword`, `VerifyPassword`, `DeriveKey`, `PwhashStrength.{Interactive,Moderate,Sensitive}` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `DeriveKey` equals libsodium's `crypto_pwhash`. `SecretStreamEncryptStream.ForPassphrase`/`SecretStreamDecryptStream.ForPassphrase` write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once, on the calling thread. `examples password-hashing`. |
| `AuthKey` | `Generate`, `FromBytes`, `ToBytes`, `Compute`, `Verify` | Keyed message authentication (Kupyna-KMAC). `examples misc`. |
| `KdfMasterKey` | `Generate`, `FromBytes`, `ToBytes`, `DeriveSubkey` | Deterministic subkey derivation. `examples misc`. |
| `GenericHash`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | `Hash256`, `Hash384`, `Hash512`, `Update`, `Finalize` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples misc`. |
| `StreamCipherKey` | `Generate`, `FromBytes`, `ToBytes`, `Encrypt`, `Decrypt` | Strumok-256 keystream — **unauthenticated**, `Decrypt` never fails on tampered input. Named to avoid colliding with `System.IO.Stream`. `examples misc`. |
| `RandomBytes` | `Buf` | CSPRNG-backed random bytes. `examples misc`. |
| — | `SelfTest.Run`, `DstuException` | Runtime KAT self-check (T-161); the exception type every crypto-operation failure raises (`ArgumentException` covers caller-input mistakes instead — see `Native/NativeStatus.cs`). |

**Sizes and renames.** Every key, tag, header and overhead size is a `DstuConstants` field named as in
the shared [API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)
(`SecretboxKeyBytes`, `BoxSealStreamPrefixBytes`, `PwhashSaltBytes`, ...). `Selftest` is now
`SelfTest`, with no `[Obsolete]` alias: names that differ only by case break case-insensitive .NET
languages (CA1708). A use after `Dispose` or after a `Final` chunk throws
`InvalidOperationException`.

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: `SigningKey`/`VerifyingKey` are `[Obsolete]` (warning CS0618). Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `DstuConstants.SignClassicalSecurityBits`, `Sign257…`, `Sign431…`, `Box…`, `Box384…` and `Box512ClassicalSecurityBits` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
cargo build -p uacrypt --release   # from the repo root - the SecretStream/uacrypt interop test needs this
cd bindings/dotnet
dotnet test DstuCore.Tests/DstuCore.Tests.csproj
```

Or via the project's own cross-platform QA entry point: `cargo xtask dotnet` (from the repo root).

`Directory.Build.props` turns every compiler and .NET analyzer warning into an error, at the pinned
`AnalysisLevel` `8.0-recommended`, for the library, the tests and `examples` alike (T-336).

## Examples

```sh
cd bindings/dotnet/examples
dotnet run -- secretbox
dotnet run -- box
dotnet run -- secretstream-file
dotnet run -- sign257
dotnet run -- password-hashing
dotnet run -- misc
```

## Packaging

`dotnet pack DstuCore/DstuCore.csproj -c Release` produces a `.nupkg` carrying
`runtimes/{rid}/native/` for whichever platform ran the pack (D-152) — not published to
NuGet.org (T-164 gates that on an explicit owner request, same as every other binding's own
registry).
