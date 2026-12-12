# uacrypt

CLI over `dstu-core` — Ukrainian DSTU cryptographic standards (Kalyna, Kupyna, Strumok, DSTU 4145
signatures, DSTU 9041 public-key encryption), in the
spirit of **libsodium**: mode, nonce, and algorithm choices are hardcoded per command, nothing for
the caller to misconfigure.

**Pre-1.0 — work in progress.** Not audited, not a claim of side-channel resistance. See the
project repository's `README.md` for the current released version, and `dstu-core`'s own README
(or `docs/SECURITY.md`) for the underlying primitives' verification status — every command below
inherits it.

## Commands

```
cargo install uacrypt   # or download a prebuilt binary from the project's GitHub Releases

uacrypt keygen --out key.bin
uacrypt encrypt --key key.bin --in message.bin --out sealed.bin
uacrypt decrypt --key key.bin --in sealed.bin --out message.bin
uacrypt encrypt --passphrase --in message.bin --out sealed.bin   # asks twice, no echo
uacrypt decrypt --in sealed.bin --out decrypted.bin              # asks for the passphrase
uacrypt hash --in file.bin > file.bin.kupyna256
uacrypt hash --check file.bin.kupyna256

uacrypt sign-keygen --out signing.key
uacrypt sign-pubkey --key signing.key --out verifying.key
uacrypt sign --key signing.key --in file.bin --out file.bin.sig
uacrypt verify --key verifying.key --in file.bin --sig file.bin.sig

uacrypt box-keygen --out box.key
uacrypt box-pubkey --key box.key --out box.pub
uacrypt box-seal --key box.pub --in file.bin --out file.bin.box
uacrypt box-open --key box.key --in file.bin.box --out file.bin
```

`encrypt`/`decrypt` have no message-length cap and stream `--in`/`--out` in fixed-size chunks —
built over `dstu_core::crypto_secretstream`, a genuinely chunked AEAD construction, not a
whole-buffer one. `--key` is a typed key file made by `uacrypt keygen`; `encrypt` draws a fresh random header internally
on every call and embeds it in `--out` — there is no `--nonce`/`--header` flag to supply or reuse
by mistake. `hash` streams `--in` from disk in fixed-size chunks regardless of size, fixed to
Kupyna-256 (no `--variant` choice), and works like `sha256sum`: it prints `<hex>  <path>` to
stdout, and `hash --check` verifies a file of such lines.

`sign`/`verify` are the DSTU 4145 digital-signature equivalent, built over `dstu_core::crypto_sign257`
(`m=431` keys: `dstu_core::crypto_sign431`; legacy `m=163` keys: `dstu_core::crypto_sign`)
(deterministic nonce — no RNG involved in signing itself, only in `sign-keygen`). Both stream
`--in` through Kupyna-256 (Kupyna-384 for an `m=431` key) in fixed-size chunks before signing/checking the digest, so file size is
not a memory concern. `--key` for `sign` is the signing key `sign-keygen` wrote; `--key` for
`verify` is the verifying key `sign-pubkey` derived from it (safe to share); the signature itself is
a raw 66-byte file for the `m=257` key `sign-keygen` makes. `sign-keygen431` makes an `m=431`
key (about 192-bit security, 108-byte signatures) that Diia's tools do not verify. The `m=163` curve (about 80-bit
security) is legacy only: `sign-keygen163` makes such a key, and every command that uses one
warns on stderr; its signatures are 42 bytes. `verify` prints `Signature OK` to stderr and exits 0 on a valid signature, or exits with an error (nothing written) if the message, signature, or key don't match.

Lower-level, `hazmat`-scoped commands also exist for anyone who wants direct control instead of the
misuse-resistant trio above:

```
uacrypt hazmat kalyna-block encrypt --variant 128-128 --key key.bin --in block.bin --out ct.bin
uacrypt hazmat kalyna-ccm encrypt --variant 128-128 --key key.bin --nonce nonce.bin --aad aad.bin --in msg.bin --out ct.bin --tag tag.bin
uacrypt hazmat kupyna-digest --variant 256 --in file.bin --out digest.bin
uacrypt hazmat strumok-crypt --variant 256 --key key.bin --iv iv.bin --in file.bin --out out.bin
```

`kalyna-block` operates on exactly one block (no mode, no padding). `kalyna-ccm` additionally
encrypts/authenticates arbitrary-length **short** messages (plaintext and `--aad` each capped at
255 bytes) using Kalyna-CCM as DSTU 7624:2014 §13 defines it; an empty message is rejected.

`box-seal`/`box-open` are public-key encryption (DSTU 9041, hybrid via KDF) — unlike `encrypt`
(which needs a shared symmetric key both sides already have), `box-seal` only needs the recipient's
public key. `box-keygen` uses the `l(p)=384` curve; `l(p)=256`/`l(p)=512` (`box-keygen256`/
`box-keygen512`) and the legacy
`m=163` signature curve (`sign-keygen163`, not recommended) are chosen at key generation; every other command reads the
curve from the key — see `docs/CLI.md` in the project repository for the full command reference,
including these and the remaining `hazmat`-scoped Kalyna modes (GCM/GMAC/KW/XTS).

`uacrypt keygen --out key.bin` generates a fresh 32-byte key from the OS CSPRNG. Since 0.5.0 every
key file is one text line that names its kind (`UACRYPT-SECRET-SYMMETRIC:<hex>:<check>`), so a
command given the wrong kind of key refuses it by name; `uacrypt key-import` converts a raw key file
from 0.4 or older. See `docs/CLI.md` "Key files" in the project repository.

## Status and safety

This is pre-1.0, unaudited software. See the project repository's `docs/SECURITY.md` for the full
threat model, `docs/DECISIONS.md` for every architectural decision with its citation, and `docs/TASKS.md`
for what is and isn't done yet.

## License

Dual-licensed under MIT / Apache-2.0, at your choice. See `LICENSE-MIT` and `LICENSE-APACHE` in
the project repository.
