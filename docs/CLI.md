# Using `uacrypt`

Design rationale for each behaviour below is in `docs/DECISIONS.md`.

## Installing

- **Prebuilt binary** (no Rust needed): download the archive for your system from
  [GitHub Releases](https://github.com/user137/uacrypt/releases/latest) - `uacrypt-windows-x86_64.zip`,
  `uacrypt-windows-aarch64.zip` (Windows on ARM), `uacrypt-linux-x86_64.tar.gz` or `uacrypt-macos-aarch64.tar.gz` (Apple Silicon) - and unpack it.
  It holds one program, `uacrypt` (`uacrypt.exe` on Windows); put it in a folder on your `PATH`, or
  run it from the folder you unpacked it into. It is a command-line program: run it from a terminal
  (PowerShell or Windows Terminal on Windows), not by double-clicking. If macOS refuses to open a
  downloaded copy, run `xattr -d com.apple.quarantine uacrypt` once. To check that the download
  is genuine, see [Verifying a downloaded release](#verifying-a-downloaded-release).
- **From source**, any platform Rust supports: `cargo install uacrypt`.

`uacrypt --version` confirms it works; `uacrypt help` lists the commands.

## Everyday commands

`uacrypt encrypt`/`decrypt`/`hash` are the real,
misuse-resistant top-level commands — mode, nonce, and algorithm are all hardcoded, nothing to
misconfigure:

```
uacrypt keygen --out key.bin
uacrypt encrypt --key key.bin --in message.bin --out sealed.bin
uacrypt decrypt --key key.bin --in sealed.bin --out decrypted.bin
uacrypt hash --in file.bin > file.bin.kupyna256
uacrypt hash --check file.bin.kupyna256
```

**`encrypt`/`decrypt` have no message-length cap and stream `--in`/`--out` in fixed-size chunks** —
they're built over `dstu_core::crypto_secretstream`, a genuinely chunked construction over `hazmat::kalyna_gcm`, not the earlier
whole-buffer `crypto_secretbox` - a large input file no
longer means a correspondingly large in-memory buffer. `crypto_secretbox` itself is unchanged and still available as a library
primitive for whole-message use, just no longer what this CLI command uses. `--key` is a typed
key file ([Key files](#key-files)) holding a 32-byte `crypto_secretstream::Key` — `uacrypt keygen
--out key.bin` generates one from the OS CSPRNG. Like every `*-keygen` command, it refuses to overwrite an
existing `--out` (with no `--force` to override it), so a repeated run cannot destroy a key, and writes the key owner-only (mode
`0600` on Unix, a current-user-only ACL on Windows). `encrypt` draws a fresh random header internally on every call
and embeds it in `--out`; there is no `--nonce`/`--header` flag to supply or reuse by mistake.

**A passphrase instead of a key file**, like `age -p`:

```
uacrypt encrypt --passphrase --in report.pdf --out report.pdf.enc   # asks twice, no echo
uacrypt decrypt --in report.pdf.enc --out report.pdf                # asks once
uacrypt encrypt --passphrase-file pass.txt --in report.pdf --out report.pdf.enc   # scripts
```

`decrypt` tells a passphrase file from a key-encrypted one by its first byte and says which one
it needs when given the other. The passphrase goes through Argon2id (`dstu_core::crypto_pwhash::
derive_key`, libsodium's `crypto_pwhash` with its `MODERATE` limits: 256 MiB of memory, t=3), so
each `encrypt` or `decrypt` with a passphrase takes about a second and 256 MiB on purpose; the
streaming itself stays bounded as above. Every language binding reads and writes the
same passphrase files (`dstu_core::crypto_pwhash::passphrase_file`). The prompt appears only when stderr is a terminal; with
stderr redirected, pass `--passphrase-file`. In Git Bash's mintty window the prompt is refused
(it would go to a hidden console): use `winpty uacrypt ...`, cmd, PowerShell or Windows Terminal,
or `--passphrase-file`. A passphrase file holds one line; a trailing newline (`\n` or `\r\n`) and a
leading UTF-8 BOM are dropped, nothing else, and a file longer than 1024 bytes, with a second
line, or not UTF-8 is refused. The passphrase is used as UTF-8 bytes with no Unicode
normalisation: a letter such as `й` typed as one precomposed character and as `и` plus a combining
mark are different passphrases. An empty passphrase is refused.

**`hash` has no such limit either** — it streams `--in` from disk in fixed-size chunks regardless of
size, fixed to Kupyna-256 (no `--variant` choice). It works like `sha256sum`: `hash --in <path>` prints one line, `<64 hex digits>  <path>`, to
stdout (the path exactly as given), and writes no file. `hash --check <file>` reads such lines,
hashes every listed file and prints `<path>: OK` or `<path>: FAILED`; it exits 1 if any file does
not match or cannot be read. The check file is validated whole before anything is hashed: every
line must be exactly `<64 hex digits><two spaces><path>` (CRLF line ends and upper-case hex are
accepted, a blank line or GNU's `*` binary marker is not), at most 16 MiB, or `--check` exits 1
naming the line and checks nothing. Relative paths are resolved against the current directory, not
the check file's. `hash --in` refuses a path that is not UTF-8 or contains a control character
(exit 2): it could not be read back as one line, and a terminal escape in a path would be echoed
back by `--check`. The digests are Kupyna-256, so a `sha256sum` file reports every line as
FAILED. On Windows, PowerShell 7 and cmd write `>` as plain UTF-8; Windows PowerShell 5.1 writes it
as UTF-16 (which `--check` names as such and refuses) and garbles non-ASCII paths even with
`Out-File -Encoding utf8`, so from 5.1 use `cmd /c "uacrypt hash --in <file> > <list>"`. One
leading UTF-8 BOM is accepted. 

`uacrypt sign-keygen`/`sign-pubkey`/`sign`/`verify` are the
digital-signature equivalent, built over `dstu_core::crypto_sign257` (DSTU 4145, `m=257`; legacy
`m=163` keys go through `dstu_core::crypto_sign`): a signature proves a
file came from whoever holds the signing key and hasn't been changed since — unlike `encrypt`, it
does not hide the file's contents, only attests to who signed it and that it's unmodified. For example:

```
uacrypt sign-keygen --out signing.key
uacrypt sign-pubkey --key signing.key --out verifying.key
uacrypt sign --key signing.key --in message.bin --out message.bin.sig
uacrypt verify --key verifying.key --in message.bin --sig message.bin.sig
```

`sign-keygen`'s output (`signing.key`) is secret — keep it like any other private key.
`sign-pubkey` derives the matching `verifying.key` from it, safe to share or publish. Both are typed
key files ([Key files](#key-files)); `verify` reads the curve from the verifying key's own line.
`verify` prints `Signature OK (DSTU 4145, m=257)` (or `m=431`, `m=163`) to stderr, nothing to stdout, and
exits `0` on a valid signature; on a tampered file, a tampered signature,
or the wrong verifying key, it exits `1` with an error and writes nothing — it does not, and cannot,
silently accept a mismatch:

```
$ uacrypt verify --key verifying.key --in message.bin --sig message.bin.sig
Signature OK (DSTU 4145, m=257)
$ echo $?
0

$ echo "tampered" > message.bin
$ uacrypt verify --key verifying.key --in message.bin --sig message.bin.sig
uacrypt: verify: signature does not verify - message, signature, or key do not match
$ echo $?
1
```

`sign-keygen` makes a key on DSTU 4145's `m=257` curve, what real Diia-issued qualified
signatures use in production (confirmed from an actual issued certificate). Only the curve is shared:
keys and signatures have `uacrypt`'s own format, they are not a qualified signature (KEP), and
`verify` does not check a `.p7s` or `.asice`. `sign` writes a 66-byte
signature with it. `sign-keygen257` is an older name for the same command. The curve is chosen
once, at key generation, and recorded in the key: `sign-pubkey`, `sign` and `verify` read it from
there.

`sign-keygen431` makes a key on DSTU 4145's `m=431` curve, about 192-bit security (the level NSA's
CNSA suite set with P-384); `sign` hashes the file with Kupyna-384 and writes a 108-byte signature
with it. As with `m=257`, both sides need `uacrypt` or `dstu-core`.

The `m=163` curve gives only about 80-bit security and is not recommended (see
`docs/SECURITY.md` "Elliptic-curve exposure"). Use it only to interoperate with a system that
accepts nothing else: `sign-keygen163` makes such a key, `sign` writes a 42-byte signature with
it, and generating an `m=163` key, or signing, verifying or deriving a verifying key with one,
prints a warning to stderr (stdout is unaffected; `key-import` only converts and stays silent):

```
$ uacrypt sign-keygen163 --out signing163.key
uacrypt: warning: DSTU 4145 m=163 gives only about 80-bit security and is not recommended - use an m=257 key from `uacrypt sign-keygen` (docs/SECURITY.md)
```

`uacrypt box-keygen`/`box-pubkey`/`box-seal`/`box-open` are public-key encryption, built over `dstu_core::crypto_box` (DSTU 9041, hybrid via KDF):
unlike `encrypt` (which needs a shared symmetric key both sides already have), `box-seal` only needs
the recipient's public key — anyone can seal a message only the matching secret key can open:

```
uacrypt box-keygen --out box.key
uacrypt box-pubkey --key box.key --out box.pub
uacrypt box-seal --key box.pub --in message.bin --out message.bin.box
uacrypt box-open --key box.key --in message.bin.box --out opened.bin
```

`box-keygen` makes a key on DSTU 9041's `l(p)=384` curve (E384/1, about 192-bit security,
docs/SECURITY.md). Its output (`box.key`) is secret. `box-pubkey` derives the matching `box.pub` (the
curve point's `x`-coordinate only) from it, safe to share or publish. Both are typed key files
([Key files](#key-files)), so `box-seal` refuses a secret key by name instead of sealing to it.
`box-seal`/`box-open` stream `--in` in bounded memory like `encrypt`/`decrypt`. A file sealed by
uacrypt 0.4-0.6 is refused: see [Upgrading from older versions](#upgrading-from-older-versions).

For the smaller `l(p)=256` curve (E256/1, about 128 bits) or the larger `l(p)=512` one
(E512/1), generate the key with `box-keygen256` or `box-keygen512` instead (`box-keygen384` is the
same as `box-keygen`); `box-pubkey`, `box-seal` and `box-open` read the curve from the key. Keys
are 32 or 64 bytes instead of 48, and a sealed file under 8 KiB has 183 or 311 bytes of overhead
instead of 231. A file sealed to one curve's key is refused by another curve's key like any other
wrong key.

```
uacrypt box-keygen512 --out box512.key
uacrypt box-pubkey --key box512.key --out box512.pub
uacrypt box-seal --key box512.pub --in message.bin --out message.bin.box512
uacrypt box-open --key box512.key --in message.bin.box512 --out opened512.bin
```

## Command-line rules

Every input is a named flag: `--key k` or `--key=k`. A flag
given twice, a flag with no value (`--key --in x` does not make `--in` the key path), a value on a
flag that takes none, an unknown flag and a bare positional argument are all usage errors, with a
"did you mean" suggestion for a near-miss command, subcommand or flag. A path that really starts
with `--` can be passed as `--in=--odd-name`. `uacrypt help` prints the overview and `uacrypt help
<command>` the same text as `uacrypt <command> --help`.

**Exit status.**

| Code | Meaning | Examples |
|---|---|---|
| 0 | success | also `--help`, `help`, `--version` |
| 1 | the input was checked and rejected | authentication failed, bad signature, truncated or malformed ciphertext, an empty or over-long message for a mode that forbids it, a wrong-length signature or tag, a `hash --check` file that is malformed or lists a file that does not match or cannot be read |
| 2 | usage error | unknown command or flag, missing/repeated flag, missing value, missing subcommand, an argument that is not valid Unicode |
| 3 | a file or key could not be used | missing or unreadable file, a key file of the wrong kind, damaged or not typed (see [Key files](#key-files)), wrong-size or invalid key/nonce/IV/tweak, an `--out` that already exists (see below) |

A script can therefore tell "this file was forged" (1) from "I typed the command wrong" (2).

**Existing output files.** No command replaces an
existing file unless you pass `--force`; without it an existing `--out` (or `--nonce`/`--tag` on
`kalyna-ccm`/`kalyna-gcm encrypt`) is refused with exit 3 before any work is done, and the message
says when it is the `--in` file itself. `--in` and `--out` may name the same file (encrypt or
decrypt in place) only with `--force`. An output naming another output or one of the command's
key inputs (`--key`, `--iv`, `--tweak`, or a decrypt-side `--nonce`/`--tag`) is a usage error
(exit 2), with or without `--force`, so `decrypt --key k.key --out k.key --force` cannot replace
the key with plaintext. The result is written to a temp file next to the
output and renamed onto it only when the command succeeds, so a failed command leaves no output file,
no temp file and, with `--force`, the old file unchanged. The same holds when the command is
interrupted (Ctrl-C/Ctrl-Break, SIGINT/SIGTERM/SIGHUP, closing the console window); only a
hard kill (`kill -9`, Task Manager's End task, power loss) can leave a `<out>.uacrypt-tmp-<hex>`
file and an empty `<out>` behind - delete both by hand, the temp file may hold decrypted data. `--force` replaces a symlink at the
output path, never the file it points to. Every output file is created owner-only, also when
`--force` replaces a shared file: mode `0600` on Unix (`chmod` it to share it), and on Windows a
protected ACL granting only the current user, with nothing inherited from the folder (`icacls` to share it). Key files
(`*-keygen`, `sign-pubkey`, `box-pubkey`, `key-import`) are never replaced at all and do not
accept `--force`: `box-pubkey --key box.key --out box.key` would otherwise destroy the secret key.
No other command replaces an existing key file either, with or without `--force`: an `--out` that starts like a typed key line (`UACRYPT-SECRET-...:`
or `uacrypt-...-public:`) is refused with exit 3, and so is an existing output that cannot be read
to check. Delete the file yourself if you really mean to replace it. Raw keys of the lower-level
commands are not recognised.
A killed process (power loss, `kill -9`) can leave an empty output file, which the next run
refuses until you delete it or pass `--force`.

**stdin and stdout.** `--in -` reads stdin in
`encrypt`, `decrypt`, `hash`, `sign`, `verify`, `box-seal` and `box-open`; `--out -` writes stdout
in `encrypt`, `decrypt`, `sign`, `box-seal` and `box-open`, and prints the public key line of
`sign-pubkey`, `box-pubkey` and `key-import` (public kinds only):

```
tar c docs | uacrypt encrypt --key key.bin --in - --out docs.tar.enc
uacrypt decrypt --key key.bin --in docs.tar.enc --out - | tar x
uacrypt sign-pubkey --key signing.key --out -
cat report.pdf | uacrypt hash --in -          # prints "<hex>  -"
```

- Binary output (everything above except the public keys) is refused with exit 2 when stdout is a
  terminal - it would garble the screen. To read a decrypted text on screen, pipe it: `--out - |
  more`. Checked in cmd, PowerShell 7, Git Bash (mintty) and a Linux terminal.
- Secret keys are never written to stdout: `--out -` on every `*-keygen` command and on a secret
  `key-import` is a usage error. `--key` never reads stdin.
- `hash --check -` reads the checksum list from stdin (like `sha256sum -c -`, same 16 MiB cap and
  grammar). A line for `-` inside any list is never read from stdin - an untrusted list must not
  consume or wait on your script's stdin - so it is reported as `-: FAILED (stdin is not read from
  a check list ...)` and counts as a failure; a file really named `-` is listed as `./-`. For the
  same reason a list entry is opened only if it is a local regular file: a directory, a device
  (`CONIN$`, `/dev/tty`, `/dev/zero`), a FIFO or, on Windows, a UNC or `\\?\`/`\\.\`/`\??\` path
  is reported as `FAILED (not a local regular file ...)` without being read. A UNC
  or `\??\` path is refused before any file-system call, so no connection is made; on Windows the
  type check itself opens a device with no access rights, which reads nothing.
- Every other path flag (`--key`, `--sig`, `key-import --in`, and all paths of
  the `hazmat` commands) refuses `-` as a usage
  error, so `-` never silently names a file. A file really named `-` is `./-`.
- `--force` with `--out -` is a usage error: there is no file to replace.
- **`decrypt --out -` can print part of a message.** Each chunk is written once its tag verifies,
  so nothing unauthenticated is ever printed, but a stream cut short or tampered with halfway
  prints its verified beginning before the error. The last chunk is printed only once the input
  is known to end right after it, so a file with extra bytes appended never prints its end. The error then ends with "the output already
  written to stdout is INCOMPLETE - discard it", and the exit status is non-zero (1 for a bad
  file, 3 if stdout itself failed). Check it: in a shell pipeline such as `... --out - | tar x`
  the pipeline's status is `tar`'s unless you `set -o pipefail`. With `--out <file>` nothing is
  written unless the whole file verifies. `box-open` behaves the same way.
- Windows (measured 2026-09-24): cmd and PowerShell 7.6 passed a 100 kB `encrypt --out -` through
  `>` and through `| uacrypt decrypt --in -` byte for byte. Windows PowerShell 5.1 re-encodes a
  native command's output as text, which corrupts binary data: its `>` turned a 310-byte output
  into 594 bytes starting `FF FE` (UTF-16), and its `|` fed `decrypt` data starting `EF` (a UTF-8
  byte-order mark). `decrypt` names this cause when it sees such a start. From 5.1, use
  `--out <file>` or `cmd /c "..."`.
- A closed pipe is an error, not a silent stop: `decrypt ... --out - | head -c 100` makes
  `decrypt` exit 3 with the INCOMPLETE message once `head` exits, which fails a `set -o pipefail`
  pipeline.
- `encrypt`/`decrypt`/`box-seal`/`box-open`/`hash`/`sign`/`verify` read stdin in the same
  fixed-size chunks as a file.

**Progress.** When stderr is a terminal and `--in` is
a file of 64 MiB or more, `encrypt`, `decrypt`, `hash`, `sign` and `verify` show one line on
stderr, such as `uacrypt: 1.2 GiB / 4.0 GiB (30%)`. It is redrawn at most 10 times a second and
erased before the command prints its result or its error. For stdin, where the size is unknown, it
is a byte counter (`uacrypt: 96.0 MiB read`) that appears once 64 MiB have been read. There is no
flag: with stderr redirected or piped (`2>file`, `2>&1 | ...`, a script, CI) nothing is printed at
all. `box-seal`/`box-open` show the same line, and the `hazmat` commands never do. Known cosmetic limit:
in `decrypt --out - | more` on a large file, the line is drawn over the pager's screen, because
both share the terminal (do not silence it with `2>/dev/null` - that hides the INCOMPLETE warning
too). Ctrl-C leaves the last line on screen without a newline.

## Low-level `hazmat` commands

What exists below this level: the `uacrypt hazmat` commands (`kalyna-block`, `kalyna-ccm`,
`kalyna-gcm`, `kalyna-gmac`, `kalyna-kw`, `kalyna-xts`, `kupyna-digest`, `strumok-crypt`), raw
primitives added for binary-level performance comparisons and interop with other DSTU
implementations (`docs/PERFORMANCE.md`) rather than everyday use -
`hash` and `encrypt`/`decrypt` above are what most users want. They have no misuse protection (you
choose the nonce, IV and key bytes; some detect no tampering), so since 0.8.0 they are reachable
only as `uacrypt hazmat <command>`: `uacrypt hazmat` lists them, the everyday help and the shell
completions do not offer them, and every run prints a one-line warning to stderr naming the
command to use instead. 

`kalyna-block` is a single block (no mode, no padding):

```
uacrypt hazmat kalyna-block encrypt --variant 128-128 --key key.bin --in block.bin --out ct.bin
uacrypt hazmat kalyna-block decrypt --variant 128-128 --key key.bin --in ct.bin --out pt.bin
```

`--key`/`--in`/`--out` are raw binary files of the variant's exact byte length (16/32/64 bytes
depending on variant — see `--variant`'s five values).

`kupyna-digest` hashes with a selectable variant (`hash` above is simpler for everyday use - fixed
to Kupyna-256, no `--variant` flag):

```
uacrypt hazmat kupyna-digest --variant 512 --in report.pdf --out report.pdf.kupyna512
```

`strumok-crypt` is the bare Strumok keystream cipher (XOR-based) - **not authenticated**: a
tampered output decrypts silently into wrong plaintext, there is no tag to detect it. Never reuse
the same `--key`/`--iv` pair for two different messages - doing so lets an attacker recover both
messages by XORing the two ciphertexts together. Use `encrypt`/`decrypt` instead for a file cipher
that detects tampering:

```
uacrypt hazmat strumok-crypt --variant 256 --key key.bin --iv iv.bin --in message.bin --out sealed.bin
```

`--variant` is the key size in bits (256 or 512); `--iv` is always exactly 32 bytes regardless of
variant.

`kalyna-ccm` additionally encrypts/authenticates **short**
messages (plaintext and `--aad` each capped at 255 bytes, see `hazmat::kalyna_ccm`'s doc comment)
using Kalyna-CCM as DSTU 7624:2014 §13 defines it. An empty `--in` is rejected: the standard does not
define CCM for an empty message. Tags differ from UAPKI's and Bouncy Castle's on some inputs, for
example when `--aad` is omitted (see [COMPATIBILITY.md](COMPATIBILITY.md)):

```
uacrypt hazmat kalyna-ccm encrypt --variant 128-128 --key key.bin --nonce nonce.bin --aad aad.bin --in msg.bin --out ct.bin --tag tag.bin
uacrypt hazmat kalyna-ccm decrypt --variant 128-128 --key key.bin --nonce nonce.bin --aad aad.bin --in ct.bin --out pt.bin --tag tag.bin
```

`--nonce` is a raw file of exactly the variant's block length (16/32/64 bytes) — but it's an
**output** on `encrypt`, not an input: `encrypt` generates a fresh random nonce itself (via the OS
CSPRNG) and writes it there, so there is nothing for you to supply or accidentally reuse. `decrypt`
reads `--nonce` back (the value `encrypt` produced) as an input, same as `--tag`. `--aad` is
optional (an empty AAD is used if omitted); `decrypt` verifies the tag before writing `--out` and
fails without writing anything on a mismatch. The standard requires only the nonce's first
`block − N_Б − 1` bytes to be unique per key (11 bytes for a 128-bit block), so a random nonce is good
for roughly 2^44 messages per key there.

Four more `hazmat`-scoped, per-mode benchmarking/interop commands exist alongside `kalyna-ccm`
, all with the same `--variant` (one of the five Kalyna block/
key-size combinations) and `--iterations` (benchmark timing) flags:

- `kalyna-gcm encrypt`/`decrypt` — Kalyna-GCM (`--nonce`/`--tag` files, `--aad` optional), the same
  construction `crypto_secretbox`/`crypto_secretstream` build on internally (DSTU 7624:2014 §12), exposed here with no message-length cap and no hidden nonce. An empty `--in` with no
  `--aad` is rejected.
- `kalyna-gmac compute`/`verify` — Kalyna-GMAC, a full-block tag, no encryption, no nonce. An empty
  `--in` is rejected.
- `kalyna-kw wrap`/`unwrap` — Kalyna key wrap (1..=20 block-aligned blocks in, one block longer
  out, checksummed).
- `kalyna-xts encrypt`/`decrypt` — Kalyna-XTS disk-sector mode (confidentiality only, no tag — the
  correct design for this use case, not a gap; caller supplies the `--tweak` block).

Run any of them with no arguments (or `--help`) for the full flag reference and an example -
covered here at a summary level since their shape mirrors `kalyna-ccm`/`kalyna-block` above rather
than needing separate full walkthroughs.

`kalyna-cmac` was removed in 0.7; see [Upgrading from older versions](#upgrading-from-older-versions).

None of `kalyna-block`/`kupyna-digest`/`strumok-crypt`/`kalyna-ccm`/`kalyna-gcm`/
`kalyna-gmac`/`kalyna-kw`/`kalyna-xts` is the `encrypt`/`decrypt`/`hash` surface above - all eight
stay as lower-level, hazmat-scoped tools for anyone who explicitly wants that level of control, or
is benchmarking a specific primitive directly.

## Shell completions and the man page

`uacrypt completions <shell>` prints a tab-completion script for bash, zsh, fish or PowerShell, and
`uacrypt man` prints the `uacrypt(1)` manual page (the overview plus every command's `--help`).
Both are built from the same table the argument parser scans with, so they offer exactly the
flags each command accepts, its subcommands and the fixed values of `--variant`/`--kind`; other
flag values complete as file names. A script is static -
completing never runs `uacrypt` - so regenerate it after upgrading. The benchmark `--iterations`
of `sign`/`verify`/`box-seal`/`box-open` is not offered (see `docs/PERFORMANCE.md`).

```sh
# bash (bash-completion 2.x loads this directory on demand)
uacrypt completions bash > ~/.local/share/bash-completion/completions/uacrypt
# zsh: any directory on $fpath; e.g. fpath=(~/.zfunc $fpath) in ~/.zshrc before compinit
uacrypt completions zsh > ~/.zfunc/_uacrypt
# fish
uacrypt completions fish > ~/.config/fish/completions/uacrypt.fish
# man page
mkdir -p ~/.local/share/man/man1 && uacrypt man > ~/.local/share/man/man1/uacrypt.1
```

PowerShell (Windows PowerShell 5.1 or PowerShell 7): save the script once, then dot-source it from
your profile, so no shell start runs `uacrypt`:

```powershell
uacrypt completions powershell | Set-Content -Encoding ascii "$HOME\uacrypt-completion.ps1"
Add-Content $PROFILE '. "$HOME\uacrypt-completion.ps1"'
```

## Verifying a downloaded release

From 0.4.0 on, every GitHub Release carries `SHA256SUMS`, its Sigstore signature bundle
`SHA256SUMS.sigstore.json`, and a CycloneDX SBOM (`uacrypt.cdx.json`); every asset also has a
GitHub build-provenance attestation. Download the asset plus the two `SHA256SUMS` files into
one directory, then:

```sh
# 1. The checksum file was signed by this repository's release workflow, from a release tag
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/user137/uacrypt/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS

# 2. The asset matches the signed checksum (--ignore-missing: only the files you downloaded)
sha256sum --ignore-missing -c SHA256SUMS
#    macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
#    Windows PowerShell: compare (Get-FileHash <file> -Algorithm SHA256).Hash with its line in SHA256SUMS

# 3. Optional, independent of 1-2: GitHub's provenance record for the asset
gh attestation verify uacrypt-linux-x86_64.tar.gz --repo user137/uacrypt \
  --signer-workflow user137/uacrypt/.github/workflows/release.yml --source-ref refs/tags/v0.4.0
```

In step 3, `--source-ref` accepts only an asset built from that release tag, not from a branch; put
your version there.

Step 1 needs cosign v3, or cosign v2 with `--new-bundle-format` added: the bundle is in the newer
Sigstore bundle format, and cosign v2 without that flag fails with "bundle does not contain cert".

The binaries are built with `cargo auditable`, so `cargo audit bin uacrypt` checks the dependency
versions compiled into a downloaded binary against the RustSec advisory database.

## File formats

What each command writes, byte by byte. Sizes are in bytes, `||` means concatenation, and
multi-byte integers are little-endian. `uacrypt --version` prints the `encrypt` stream format
version next to the release version (currently `2`); `box-seal` files carry their own
version byte (`3` since 0.7.0) in front of that stream.

**Why containers.** Every everyday command writes a self-describing container, not a bare
ciphertext. The container holds what decryption needs (the header, the KEM ciphertext), a format
version where one exists, and the true ciphertext length inside every authentication tag. The
Kalyna-GCM/GMAC tag in `hazmat` binds the exact length itself, as DSTU 7624:2014 §12 specifies;
the containers bind it a second time, as defence in depth.

| Command | File | Layout |
|---|---|---|
| `keygen` | symmetric key | a key line, see [Key files](#key-files) |
| `encrypt` | encrypted file | `version (1) \|\| header (32)`, then one or more records, each `chunk tag (1) \|\| ciphertext length (4) \|\| ciphertext \|\| auth tag (16)` |
| `encrypt --passphrase` / `--passphrase-file` | encrypted file | `0x50 \|\| 0x01 \|\| 0x01 \|\| m_cost KiB (4) \|\| t_cost (4) \|\| p_cost (1) \|\| salt (16)`, then the `encrypt` layout above |
| `box-keygen` / `box-keygen256` / `box-keygen384` / `box-keygen512` / `box-pubkey` | secret / public key | a key line each (the public key is the curve point's `x`-coordinate) |
| `box-seal` | sealed file | `version (1, = 3) \|\| KEM ciphertext (128, or 176/256 for an l(p)=384/512 key) \|\| <the encrypt stream format>`: 183, 231 or 311 bytes for an input under 8 KiB, plus 21 per further started 8 KiB (older versions: see [Upgrading](#upgrading-from-older-versions)) |
| `sign-keygen` / `sign-keygen257` / `sign-keygen431` / `sign-keygen163` | signing key | a key line (the scalar `d`, big-endian) |
| `sign-pubkey` | verifying key | a key line (`x \|\| y`) of the signing key's curve |
| `sign` | signature | `s \|\| r`, big-endian (DSTU 4145 §5.10): 66 raw bytes for an m=257 key, 108 for m=431, 42 for m=163; `verify` picks the curve from the verifying key's kind |
| `hash` | digest line (stdout) | `<64 lower-case hex digits>  <path>` and a newline (Kupyna-256); `kupyna-digest --out` writes the raw 32 or 64 bytes |

The `encrypt` record rules:
- the version byte is currently `2` and is bound into the stream's key derivation, so a changed
  version byte never decrypts; `decrypt` names an unsupported version instead of reporting an
  authentication failure. Files from `uacrypt` 0.3.x and earlier have no version byte and cannot
  be read;
- the plaintext is split into 8192-byte chunks, one record each; every record but the last is
  exactly 8192 bytes, so the chunk size is part of the format;
- the chunk tag byte is `0` (message) for every record but the last, and `3` (final) for the last;
- an empty input still produces one final record with a zero-length ciphertext;
- `decrypt` rejects a record longer than 8192 bytes, a non-final record of any other length than
  8192, a missing final record (a truncated file) and any bytes after the final record;
- every record's auth tag covers its position in the stream, its chunk tag and its exact length,
  so records cannot be reordered, dropped, cut or extended.

The passphrase header:
- `0x50` marks a passphrase file (a key-encrypted file starts with its version byte, `2`), then
  the passphrase container version `1` and the KDF id `1` (Argon2id v1.3);
- the Argon2id costs are `m_cost = 262144` KiB, `t_cost = 3`, `p_cost = 1`; `decrypt` refuses any
  other values before running Argon2, so a changed header cannot make it allocate more memory;
- the stream key is Argon2id(passphrase, salt) with no secret and no associated data, 32 bytes -
  the same bytes libsodium's `crypto_pwhash` gives, so any Argon2id library can recompute it;
- the header itself carries no tag: a changed salt gives a different key and the first record
  fails (reported as a wrong passphrase, or a changed file); a changed marker, version, KDF id or
  cost is refused by name.

### Key files

Every key a `uacrypt` command writes
or reads (`keygen`, `sign-*`, `box-*`, `encrypt`/`decrypt`, `verify`) is one ASCII text line:

```
<prefix>:<key as lower-case hex>:<check as lower-case hex>
```

followed by one `\n` (a `\r\n` from a Windows editor is accepted too). Nothing else is allowed: no
spaces, no second line, no byte-order mark, no upper-case hex. The prefix names the kind:

| Kind (`key-import --kind`) | Prefix | Key bytes | Made by |
|---|---|---|---|
| `symmetric` | `UACRYPT-SECRET-SYMMETRIC` | 32 | `keygen` |
| `sign163-secret` / `sign163-public` | `UACRYPT-SECRET-SIGN163` / `uacrypt-sign163-public` | 21 / 42 | `sign-keygen163` / `sign-pubkey` |
| `sign257-secret` / `sign257-public` | `UACRYPT-SECRET-SIGN257` / `uacrypt-sign257-public` | 33 / 66 | `sign-keygen` / `sign-pubkey` |
| `sign431-secret` / `sign431-public` | `UACRYPT-SECRET-SIGN431` / `uacrypt-sign431-public` | 54 / 108 | `sign-keygen431` / `sign-pubkey` |
| `box256-secret` / `box256-public` | `UACRYPT-SECRET-BOX256` / `uacrypt-box256-public` | 32 / 32 | `box-keygen256` / `box-pubkey` |
| `box384-secret` / `box384-public` | `UACRYPT-SECRET-BOX384` / `uacrypt-box384-public` | 48 / 48 | `box-keygen` (or `box-keygen384`) / `box-pubkey` |
| `box512-secret` / `box512-public` | `UACRYPT-SECRET-BOX512` / `uacrypt-box512-public` | 64 / 64 | `box-keygen512` / `box-pubkey` |

Secret keys have an upper-case prefix so they are hard to mistake for something to share; public
keys are short enough to paste into an email or chat. The check is the first 4 bytes of
Kupyna-256 over `"uacrypt-key-v1" || 0x00 || prefix || 0x00 || key bytes`, so a mistyped or
edited key is reported as damaged instead of becoming a key nobody holds. For example, the 32-byte
key `00 01 .. 1f` as a box public key is:

```
uacrypt-box256-public:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f:4614d28c
```

Programs read and write the same line with `dstu_core::key_line` in Rust, `dstu_key_line_encode` and
`dstu_key_line_decode` in C, and the key-line functions of each language binding.

A command given a key of another kind stops before doing any work and names both kinds and the
command that makes the right one (exit 3). A key file is at most a few hundred bytes; a larger
file is refused without being read whole. The lower-level commands (`kalyna-*`, `strumok-crypt`,
`kupyna-digest`) keep taking raw key bytes, for interop with other DSTU implementations.

**Keys from uacrypt 0.4 or older** are raw bytes and are refused with a pointer to `key-import`,
which converts one file:

```
uacrypt key-import --kind box256-secret --in old-box.key --out box.key
```

`--kind` is the only place a key's kind is ever typed by hand, so the raw bytes are checked exactly
as the commands that use them check them (a verifying key must still start with the curve byte
0.4 wrote: `01` for m=163, `02` for m=257). `key-import` prints the new file's check value and, for
a secret key, the check value of its public key - compare it with the last field of the public key
file you already shared. Like every keygen, it never overwrites an existing file. The `sign431-*` kinds
are not accepted: 0.4 and older never wrote m=431 keys, so there is nothing to convert.

**Raw, uncontained outputs.** `kalyna-gcm` writes the ciphertext, nonce and tag as separate raw
files, and `kalyna-gmac` writes a bare tag. They carry no format version and no nonce binding
(`kalyna-gcm`'s tag does not cover the nonce). For files, use `encrypt` or `box-seal`.

## Upgrading from older versions

**`encrypt` files from 0.3.x and earlier.** A file the
prior `crypto_secretbox`-backed `encrypt` produced cannot be read by this `decrypt`, and vice versa.

**0.4.0 changed the `encrypt`/`box-seal` file formats (both curves)**. Files written by 0.3.x don't open with 0.4.0. `box-open` almost
always reports them as a different format version; ~1 in 256 happen to start with the current
version byte and report an authentication failure instead. Decrypt them with the release that
wrote them, then re-encrypt.

**`box-seal` files from 0.4-0.6** (format 2, one chunk, at 256/512 only). Since 0.8.0 such a file is refused
as an unsupported version: open it with uacrypt 0.7.x, and re-seal it if you still need it.
0.6 cannot open 0.7 output.

**Key files from 0.4 or older:** convert them with `key-import`, see [Key files](#key-files).

**`sign-keygen` makes an `m=257` key after 0.8.2.** In 0.8.2 and earlier it made an `m=163` key;
that is now `sign-keygen163`, which warns on stderr, as do `sign-pubkey`, `sign` and `verify`
given an `m=163` key. Existing `m=163` keys keep working. A script that needs
`m=163` must call `sign-keygen163`; `sign-keygen257` still works and makes an `m=257` key.

**Signatures from 0.9.0 and earlier do not verify from 0.10.0.** The two halves of a signature now stand
in the order of the standard, `s || r`. Sign the file again, or swap the halves of the signature
file: 33 + 33 bytes for `m=257`, 21 + 21 for `m=163`.

**An empty file is no longer signed** from 0.10.0: the standard excludes it. `sign` fails, and `verify` says that
the signature does not verify, also for one that an older version made.

**`box-keygen` makes an `l(p)=384` key from 0.10.0.** Up to 0.9.0 it made an `l(p)=256` key;
that is now `box-keygen256`. Existing keys of any curve keep working, since `box-pubkey`,
`box-seal` and `box-open` read the curve from the key. A script that needs an `l(p)=256` key must
call `box-keygen256`.

**Removed command names.** Up to 0.4, the non-keygen commands had curve twins (`sign-pubkey257`, `sign257`, `box-pubkey512`,
`box-seal512`, `box-open512`). They are gone in 0.5.0; each name now fails as a usage error
(exit 2) that names the command to use instead. Since 0.8.0 the low-level commands live under `uacrypt hazmat`. Their old top-level names (`uacrypt kalyna-block`, ...) fail as a usage
error (exit 2) that names the new form.

`kalyna-cmac` was removed in 0.7: DSTU 7624:2014 §9's CMAC is
not secure against chosen messages (`MAC(0-block || Y) = E_K(Y)`, so tags can be forged). Running
it prints that reason; the construction stays in the library as `hazmat::kalyna_cmac`, for interop
with the standard's text only.

For a raw binary digest file (the 0.4 `hash --out` output), use
`uacrypt hazmat kupyna-digest --variant 256 --out`.
