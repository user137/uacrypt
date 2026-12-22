# One API across the eight bindings

The Python, Node.js, Ruby, PHP, Java, .NET, Go and C++ bindings wrap the same `crypto_*` modules
and promise the same behavior. This page states the rules. The data the tests run lives in two
files (T-335, `docs/DECISIONS.md` D-276):

- `crates/dstu-core/tests/vectors/api/operations.json`: every operation by a canonical id
  (`secretbox.seal`, `sign257.verify_digest`, `self_test`, ...), its exact name in each binding,
  every size constant with its value and per-binding name, and the old names each binding still
  accepts.
- `crates/dstu-core/tests/vectors/api/behavior.json`: behavior cases. Each case is a list of
  steps over operation ids, with the outcome each step must give: success, a boolean, bytes equal
  (or not equal) to a value, a length, or an error of one of three categories.

Each binding's own suite reads both files: every name exists, every constant has the spec value,
every old name still works and carries the language's deprecation marker, every case gives the
spec's outcome. `crates/dstu-core/tests/api_behavior.rs` runs the `layer: "core"` cases against
`dstu-core` itself, so the spec is proven true of the library before any binding relies on it;
`layer: "binding"` cases check a binding's own argument handling (a wrong-length key or an
unknown strength refused before the core is called).

The spec is not a test-vector file. It checks outcomes and error categories, not output bytes
against a standard; those stay in the official vector files (`docs/ORACLES.md`). One exception: a case per
curve pins a whole signature, so that no binding can swap its halves (D-286).

## Names

A name is the canonical id in the language's own casing and shape, listed explicitly per binding,
never derived by a rule. Two shapes exist:

- Functions over bytes (Python, Node.js, Ruby, PHP, Java): `secretbox_seal(key, message)`,
  `secretboxSeal`, `DstuCore.secretbox_seal`, `dstu_core_secretbox_seal`, `SecretBox.seal`.
- Key objects (.NET, Go, C++): `SecretboxKey.Seal`, `(*SecretboxKey).Seal`,
  `SecretboxKey::Seal`. Their behavior runners build the key from bytes for each step.

Where a type implements the language's own stream interface, that interface's names win: Go's
`io.Writer`/`io.Reader` (`NewBoxEncryptWriter`, `Complete`), .NET's `Stream`
(`SecretStreamEncryptStream`), C++'s `std::ostream`/`std::istream` adapters. A language keyword
or reserved method also wins: Java's hasher ends with `finish`, since `finalize` is
`Object.finalize`.

The stream entry points have one shape everywhere: `SecretStreamEncryptor`/`SecretStreamDecryptor`
with a factory per source (`for_box`, `for_box384`, `for_box512`, `for_passphrase`, or the
language's casing). Under them, every binding exposes the same two layers for a caller who does
its own I/O: the chunk session (`SecretStreamPushState`/`SecretStreamPullState`) and the
stream-file codec (`SecretStreamFileEncryptor`/`SecretStreamFileDecryptor`, T-284).

Size constants have one name per value in every binding (`SECRETBOX_KEY_BYTES`,
`DSTU_CORE_SECRETBOX_KEY_BYTES`, `SecretBox.KEY_BYTES`, `DstuConstants.SecretboxKeyBytes`,
`SecretboxKeyBytes`, `kSecretboxKeyBytes`), as `operations.json` lists them.

## Error categories

Every failure belongs to one of three categories:

| Category | Meaning | Examples |
|---|---|---|
| `argument` | the caller passed something the operation never accepts | a 31-byte key, a secretstream auth tag that is not 16 bytes, a `feed` of other than `next_len` bytes, an empty passphrase |
| `crypto` | the input was well-formed but failed a check | a tampered ciphertext, a wrong key, a truncated stream, an unsupported format version |
| `state` | the object no longer allows the call | a closed, disposed or moved-from object, a hasher used after `finalize`, a secretstream state or stream-file codec after its `Final` chunk, a stream-file decryptor after an error (a chunk-session pull state stays usable after a failed `pull`) |

What each binding throws:

| Binding | `argument` | `crypto` | `state` |
|---|---|---|---|
| Python | `ValueError` | `DstuError` | `ValueError` |
| Node.js | `Error` with `code: 'ERR_DSTU_ARGUMENT'` | `code: 'ERR_DSTU_CRYPTO'` | `code: 'ERR_DSTU_STATE'` |
| Ruby | `ArgumentError` | `DstuCore::Error` | `ArgumentError` |
| PHP | `ValueError` | `DstuCoreException` | `ValueError` |
| Java | `IllegalArgumentException` | `DstuException` | `IllegalStateException` |
| .NET | `ArgumentException` | `DstuException` | `InvalidOperationException` |
| Go | `*ArgumentError` | `*CryptoError` | `*ArgumentError` |
| C++ | `dstu::ArgumentError` | `dstu::CryptoError` | `dstu::ArgumentError` |

`state` is reported as the binding's argument error unless the language has its own exception for
it (Java, .NET) or the binding tags errors with codes (Node.js).

A number (a size, a strength, a tag byte, a subkey id) is used exactly as given or refused as an
`argument` error. It is never rounded, wrapped or cut to fit (D-283). A PHP `float` or a Python `int`
beyond 128 bits is refused by the language's own conversion instead, with a `TypeError` or an
`OverflowError`.

When one call breaks more than one rule, the category is picked in this order: `argument`, then
`state`, then `crypto`. The caller's own mistake comes first, whatever the object's state or the
data: a 15-byte auth tag after `Final` is an `argument` error, and so is an empty passphrase
with a malformed passphrase-file header. A rule that the state itself sets is part of the state:
a stream-file decryptor's `feed` must get `next_len` bytes, so on a finished decryptor any `feed`
is a `state` error. The core checks in this order, so the bindings that link
it directly follow it; .NET, Go and C++ check lengths and the passphrase before calling the C ABI.

Verification keeps the core's two shapes, the same in every binding: `auth` verify throws a
`crypto` error on a mismatch, `sign`/`sign257`/`sign431` verify return `false`.

## Renames and old names

A renamed operation keeps its old name for one release, marked the language's own way (Python
`DeprecationWarning`, Node.js `@deprecated` typings, Ruby `:deprecated` warnings, PHP
`E_USER_DEPRECATED`/`E_DEPRECATED`, Go `Deprecated:`, C++ `[[deprecated]]`), and is listed under
`deprecated_aliases` in `operations.json`. The next release removes it and empties its list: the
names T-335 replaced were removed in bindings 0.7.0. In Java and .NET, where the old
and new names differ only by letter case, no alias is possible (`Selftest`/`SelfTest`:
one file on a case-insensitive file system, and a CA1708 clash for case-insensitive .NET
languages), so the old name is gone at once.

## Adding an operation

A new `crypto_*` operation goes into `operations.json` first, with its name in all eight
bindings, and into `behavior.json` with at least its argument and crypto failure cases. Every
binding's suite then fails until the binding wires it, and `api_behavior.rs` fails until the core
behaves as written.
