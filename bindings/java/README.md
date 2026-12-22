# dstu-core (Java binding)

**Provisional — not published to Maven Central, not independently audited.** See the root
project's `docs/SECURITY.md` and `docs/DECISIONS.md` for the full threat model and
per-construction status. This binding exposes the full `dstu_core::crypto_*` surface via a direct
Rust JNI wrapper (the `jni` crate, `bindings/java/native/`, `docs/bindings-strategy.md` T-51) — not
through `crates/dstu-core-capi`'s C ABI. See `docs/DECISIONS.md` D-153 for the step-0 spike that
made this choice: it joins Python/Node/Ruby/PHP's direct-binding group rather than .NET/C++/Go's
C-ABI-consuming one, avoiding a third language (C) and a doubled native-artifact packaging surface.

**Not a qualified electronic signature (КЕП).** The `sign*` functions make and check plain DSTU 4145
signatures in this library's own byte format. They do not read `.p7s`/`.asice` files, certificates
or KEP key files (Key-6.dat, .jks, .pfx), and the library has no state-expertise conclusion.

**Working with the `uacrypt` program:** `uacrypt box-keygen` makes `box384` keys, while this
binding's unsuffixed box functions use the smaller 256 curve. `uacrypt` key files are a line of
text, not the raw bytes used here: `KeyLine.encode` and `KeyLine.decode` convert between them. See
[Key files](https://github.com/user137/uacrypt/blob/master/docs/CLI.md#key-files).

Build/test toolchain is a modern JDK (17 recommended, matching this project's Raspberry Pi rig's
Debian 12 default); the *published* artifact still targets **Java 8** bytecode
(`maven.compiler.release` in `pom.xml`) — Java 8 has real, ongoing enterprise/PKI-adjacent
footprint, the same audience this binding's Bouncy-Castle-incumbent framing already targets.

## Building

```sh
cd bindings/java/native
cargo build --release        # builds the native dstu_core_java.{dll,so,dylib}
cd ..
mvn compile                  # copies the native library onto the classpath, compiles the Java sources
```

```java
import ua.dstucrypto.dstucore.SelfTest;
import ua.dstucrypto.dstucore.SecretBox;

SelfTest.run(); // re-verifies official KAT vectors against this exact compiled build, throws on any mismatch

byte[] key = SecretBox.keygen();
byte[] sealed = SecretBox.seal(key, "a message worth protecting".getBytes("UTF-8"));
byte[] plaintext = SecretBox.open(key, sealed);
```

## Usage

See `examples/` for complete, runnable programs, and `src/test/java/` for the full
correctness/rejection/misuse suite each surface is verified against (D-64/D-65).

| Type | Members | Notes |
|---|---|---|
| `SecretBox` | `keygen`, `seal`, `open` | Single-message authenticated encryption. `examples secretbox`. |
| `Box` | `keygen`, `publicKey`, `seal`, `open`; `SecretStreamEncryptor.forBox`, `SecretStreamDecryptor.forBox` | Public-key encryption (hybrid via KDF over `hazmat::dstu9041`, `l(p)=256`, D-169). `seal`/`open` hold the whole message in memory; the `forBox` streams write and read the same bytes (format v3) chunk by chunk, as `uacrypt box-seal`/`box-open` do (`forBox384`/`forBox512` for `Box384`/`Box512`). `examples box`. |
| `Box384` | Same members as `Box` | `l(p)=384`/E384/1 sibling of `crypto_box` (T-297) — distinct class, not interchangeable. `examples box384`. |
| `Box512` | Same members as `Box` | `l(p)=512`/E512/1 sibling of `crypto_box` (T-193/T-204) — distinct class, not interchangeable. `examples box512`. |
| `SecretStream`, `SecretStreamEncryptor`, `SecretStreamDecryptor`, `SecretStreamFileEncryptor`, `SecretStreamFileDecryptor` | `keygen`; `OutputStream`/`InputStream` subclasses; the stream-file codec they drive, for your own I/O | Chunked streaming AEAD. Wire format matches `uacrypt encrypt`/`decrypt` exactly (D-118). `close()` deliberately never emits the `Final` chunk — call `complete()` explicitly on the success path (it also flushes the sink); `close()` closes the sink or source, as `java.io` filter streams do (0.2.0, T-275); see the class doc comment. `examples secretstream-file`. |
| `Sign` | `keygen`, `verifyingKey`, `sign`, `verify`, `signDigest`, `verifyDigest` | DSTU 4145 `m=163` digital signatures (deprecated: about 80-bit security, use the `m=257` row below for new keys), deterministic nonce (no RNG dependency). `examples sign`. |
| `Sign257` | Same members as `Sign` | `m=257` sibling of `crypto_sign` (T-199/T-204) — the curve Diia's qualified signatures use (the curve only, not the file format). Distinct class, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign257`. |
| `Sign431` | Same members as `Sign` | `m=431` sibling of `crypto_sign257` (T-338) — about 192-bit security, Kupyna-384 digest; tools built for Diia's `m=257` signatures do not verify it. Distinct class, untagged (curve dispatch stays a `uacrypt`-layer concern, D-118). `examples sign431`. |
| `KeyLine` | `encode`, `decode` | A key as the line of text `uacrypt` keeps in its key files, and back (T-348). The kind is a name, e.g. `box384-public`; a damaged line, or one of another kind, is refused. `examples keys-and-files`: a key file, a passphrase file, a file for a public key, a signed large file. |
| `Pwhash`, `PwhashStrength` | `hashPassword`, `verifyPassword`, `deriveKey`, `{INTERACTIVE,MODERATE,SENSITIVE}`; `SecretStreamEncryptor.forPassphrase`, `SecretStreamDecryptor.forPassphrase` | Argon2id (the one deliberately non-DSTU component, D-49/D-50). `deriveKey` equals libsodium's `crypto_pwhash`. The `forPassphrase` streams write and read the files `uacrypt encrypt --passphrase` makes (D-219/D-240); each runs Argon2id at 256 MiB once, on the calling thread. `examples password-hashing`. |
| `Auth` | `keygen`, `auth`, `verify` | Keyed message authentication (Kupyna-KMAC). `examples misc`. |
| `Kdf` | `keygen`, `deriveSubkey` | Deterministic subkey derivation. `examples misc`. |
| `GenericHash`, `Kupyna256Hasher`, `Kupyna384Hasher`, `Kupyna512Hasher` | `hash256`, `hash384`, `hash512`, `update`, `finish` | One-shot and streaming Kupyna hashing; Kupyna-384 is the digest `crypto_sign431` signs. `examples misc`. |
| `StreamCipher` | `keygen`, `encrypt`, `decrypt` | Strumok-256 keystream — **unauthenticated**, `decrypt` never fails on tampered input. Named to avoid colliding with `java.util.stream.Stream`. `examples misc`. |
| `RandomBytes` | `buf` | CSPRNG-backed random bytes. `examples misc`. |
| — | `SelfTest.run`, `DstuException` | Runtime KAT self-check (T-161); the exception type every crypto-operation failure raises (`IllegalArgumentException`/`IllegalStateException` cover caller-input/call-sequence mistakes instead — see `native/src/util.rs`). |

**Sizes and renames.** Every key, tag, header and overhead size is a `static final int` on its class,
named as in the shared [API spec](https://github.com/user137/uacrypt/blob/master/docs/api-spec.md)
(`SecretBox.KEY_BYTES`, `Box.PUBLIC_KEY_BYTES`, `Pwhash.SALT_BYTES`, ...). `Selftest` is now `SelfTest`,
with no deprecated alias: the two names would be the same file on Windows and macOS.

**Elliptic curves.** Every public-key encryption and signature entry above rests on the
elliptic-curve discrete logarithm problem. The `m=163` signature entry gives only about 80-bit
security and is deprecated, kept for interoperability only: the `Sign` class is `@Deprecated`. Use the `m=257` one for new keys. Each curve-based module also exposes its classical
(pre-quantum) security level in bits - `CLASSICAL_SECURITY_BITS` on `Sign`, `Sign257`, `Sign431`, `Box`, `Box384` and `Box512` - so an application can enforce its own minimum. What a break
of that problem would cost each entry, and what does not depend on it:
[Elliptic-curve exposure](https://github.com/user137/uacrypt/blob/master/docs/SECURITY.md#elliptic-curve-exposure).

## Testing

```sh
cargo build -p uacrypt --release   # from the repo root - the SecretStream/uacrypt interop test needs this
cd bindings/java/native && cargo build --release && cd ..
mvn verify   # test, then SpotBugs (T-208) - `mvn test` alone skips the latter
```

Or via the project's own cross-platform QA entry point: `cargo xtask java` (from the repo root).

## Static analysis

SpotBugs (bug-pattern detection, not a style-only linter - `pom.xml`'s `spotbugs-maven-plugin`,
`effort=Max`/`threshold=Medium`) is bound to the `verify` phase, so `mvn verify`/`cargo xtask java`
both gate on it as a real required check, not advisory (T-208). A justified finding is suppressed
with `@SuppressFBWarnings` and a `justification` string, not silently excluded.

javac itself compiles main and test sources with `-Xlint:all -Werror` (`pom.xml`'s
`maven-compiler-plugin`, T-336): a deliberate use of the deprecated `m=163` API is marked
`@SuppressWarnings("deprecation")` at that spot, with the reason beside it.

## Examples

```sh
cd bindings/java
mvn compile
javac -cp target/classes -d target/examples-classes examples/*.java
java -cp "target/classes;target/examples-classes" Main secretbox          # Windows (`;` separator)
java -cp "target/classes:target/examples-classes" Main secretbox          # Linux/macOS (`:` separator)
# ... box, box384, box512, secretstream-file, sign, sign257, sign431, password-hashing, misc
```

## Packaging

`mvn package` produces a `dstu-core-<version>.jar` carrying `native/<os-arch classifier>/` for
whichever platform ran the build (this build machine's own classifier only — cross-OS packaging is
a future `release.yml` job, same posture T-52/T-158's own step 4 took) — not published to Maven
Central (gated on an explicit owner request, same as every other binding's own registry).
