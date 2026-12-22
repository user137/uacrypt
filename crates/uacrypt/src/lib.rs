#![warn(clippy::pedantic)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! `uacrypt`'s testable logic - `main.rs` is a thin wrapper that calls [`run`] and maps the
//! result to a process exit code.
//!
//! **Pre-release and provisional - not independently audited.** The Kalyna modes behind
//! `encrypt`/`decrypt`/`kalyna-*` follow the DSTU 7624:2014 draft-edition text (`docs/DECISIONS.md`
//! D-204-D-206); `strumok-crypt` is confirmed against the DSTU 8845:2019 text (D-197). See
//! `docs/SECURITY.md`/`docs/DECISIONS.md` in the project repository for the full threat model,
//! citations, and per-construction status.
//!
//! **`kalyna-block` is deliberately not named `encrypt`/`decrypt`** - those names are the real
//! top-level commands now (`docs/TASKS.md` T-16, `docs/DECISIONS.md` D-52), built over
//! `dstu_core::crypto_secretstream` (T-40/T-70, `docs/DECISIONS.md` D-68 - migrated from
//! `dstu_core::crypto_secretbox`/D-51, which stays a separate, still-tested library primitive, not
//! removed). This command only does what `hazmat::kalyna` actually supports: exactly one block, no
//! mode, no padding - so it can't be mistaken for `encrypt`/`decrypt`, which handle a whole file of
//! any size with bounded memory (see [`run_secretstream_command`]'s doc comment).
//!
//! The `--iterations`/`--raw-schedule` flags exist for the binary-vs-binary performance comparison
//! in `docs/PERFORMANCE.md` (`docs/TASKS.md`, D-28/29/30 follow-up) - with `iterations <= 1` this is just a
//! single-block file operation.

mod cleanup;
mod completions;
mod keyfile;
mod manpage;
mod passphrase;
#[cfg(windows)]
mod private_file;
mod progress;
mod sigint;

use dstu_core::hazmat::kalyna::{
    Kalyna128_128, Kalyna128_128ExpandedKey, Kalyna128_256, Kalyna128_256ExpandedKey,
    Kalyna256_256, Kalyna256_256ExpandedKey, Kalyna256_512, Kalyna256_512ExpandedKey,
    Kalyna512_512, Kalyna512_512ExpandedKey,
};
use dstu_core::hazmat::kalyna_ccm::{
    Kalyna128_128Ccm, Kalyna128_256Ccm, Kalyna256_256Ccm, Kalyna256_512Ccm, Kalyna512_512Ccm,
};
use dstu_core::hazmat::kalyna_gcm::{
    Kalyna128_128Gcm, Kalyna128_256Gcm, Kalyna256_256Gcm, Kalyna256_512Gcm, Kalyna512_512Gcm,
};
use dstu_core::hazmat::kalyna_gmac::{
    Kalyna128_128Gmac, Kalyna128_256Gmac, Kalyna256_256Gmac, Kalyna256_512Gmac, Kalyna512_512Gmac,
};
use dstu_core::hazmat::kalyna_kw::{
    Kalyna128_128Kw, Kalyna128_256Kw, Kalyna256_256Kw, Kalyna256_512Kw, Kalyna512_512Kw,
};
use dstu_core::hazmat::kalyna_xts::{
    Kalyna128_128Xts, Kalyna128_256Xts, Kalyna256_256Xts, Kalyna256_512Xts, Kalyna512_512Xts,
};
use dstu_core::hazmat::kupyna::{Kupyna256Hasher, Kupyna384Hasher, Kupyna512Hasher};
use dstu_core::hazmat::strumok::{Strumok256, Strumok512};
pub use dstu_core::key_line::KeyKind;
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Instant;

/// Which fixed-length file a [`CliError::WrongLength`] is about. An enum rather than a string so
/// [`CliError::exit_code`] can classify it with an exhaustive match: a key or parameter file is
/// exit 3, input data (a block, a signature, a tag being verified) is exit 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthOf {
    Key,
    Nonce,
    Tweak,
    Iv,
    SigningKey,
    VerifyingKey,
    BoxSecretKey,
    BoxPublicKey,
    Box384SecretKey,
    Box384PublicKey,
    Box512SecretKey,
    Box512PublicKey,
    InputBlock,
    Signature,
    Tag,
}

impl fmt::Display for LengthOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LengthOf::Key => "key",
            LengthOf::Nonce => "nonce",
            LengthOf::Tweak => "tweak",
            LengthOf::Iv => "IV",
            LengthOf::SigningKey => "signing key",
            LengthOf::VerifyingKey => "verifying key",
            LengthOf::BoxSecretKey => "box secret key",
            LengthOf::BoxPublicKey => "box public key",
            LengthOf::Box384SecretKey => "box384 secret key",
            LengthOf::Box384PublicKey => "box384 public key",
            LengthOf::Box512SecretKey => "box512 secret key",
            LengthOf::Box512PublicKey => "box512 public key",
            LengthOf::InputBlock => "input block",
            LengthOf::Signature => "signature",
            LengthOf::Tag => "tag",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    UnknownCommand {
        command: String,
        suggestion: Option<&'static str>,
    },
    /// A curve twin removed in 0.5 (T-257, D-213); `replacement` reads the curve from the key.
    RemovedCommand {
        command: String,
        replacement: &'static str,
    },
    /// `kalyna-cmac`, removed in 0.7 because DSTU 7624 §9's CMAC can be forged (T-298, D-247).
    RemovedForgeableCmac,
    /// A low-level command called by its pre-0.8 top-level name; it now lives under `hazmat`
    /// (T-317, D-264). Holds the command's name.
    MovedToHazmat(&'static str),
    MissingSubcommand(&'static str),
    UnknownVariant(String),
    MissingFlag(&'static str),
    UnknownFlag {
        flag: String,
        suggestion: Option<&'static str>,
    },
    RepeatedFlag(&'static str),
    MissingValue(&'static str),
    FlagTakesNoValue(&'static str),
    UnexpectedArgument(String),
    InvalidIterations(String),
    Io {
        path: PathBuf,
        message: String,
    },
    WrongLength {
        what: LengthOf,
        expected: usize,
        actual: usize,
    },
    /// The mode's DSTU 7624:2014 domain excludes an empty message (`kalyna-ccm` §13.1,
    /// `kalyna-gcm`/`kalyna-gmac` §12.1 - `docs/DECISIONS.md` D-205/D-207).
    EmptyInput(&'static str),
    /// `sign`: DSTU 4145 §12 step 5 requires a non-empty message (D-287).
    SignEmptyMessage,
    PlaintextTooLong,
    AadTooLong,
    CcmVerifyFailed,
    GcmVerifyFailed,
    GmacVerifyFailed,
    KwInvalidLength,
    KwChecksumMismatch,
    XtsInvalidLength,
    Random(String),
    KeyFileExists(PathBuf),
    /// A non-key output already exists and `--force` was not given (T-258, D-214).
    /// `same_as_input` is set when it is `--in` itself (by path, after resolving symlinks).
    OutputExists {
        path: PathBuf,
        same_as_input: bool,
    },
    /// An output names the same file as another output or a key input (T-258, D-214).
    SameOutputPath(&'static str, &'static str),
    /// An existing output is a typed key file; never replaced, even with `--force` (T-268, D-216).
    OutputIsKeyFile {
        path: PathBuf,
        kind: KeyKind,
    },
    /// An existing output could not be read to rule out a key file (T-268, D-216).
    OutputUncheckable {
        path: PathBuf,
        message: String,
    },
    /// Neither of two alternative flags was given (`hash --in` / `--check`, T-259).
    MissingOneOf(&'static str, &'static str),
    /// Two mutually exclusive flags were both given.
    ExclusiveFlags(&'static str, &'static str),
    /// `hash --in` names a path that cannot be printed as one check-file line (D-215).
    HashPathUnprintable(PathBuf),
    HashCheckTooLarge {
        path: PathBuf,
        limit: usize,
    },
    HashCheckEmpty(PathBuf),
    HashCheckUtf16(PathBuf),
    HashCheckMalformed {
        path: PathBuf,
        line: usize,
    },
    HashCheckFailed {
        failed: usize,
        total: usize,
    },
    SecretstreamTruncated,
    SecretstreamVerifyFailed,
    SecretstreamUnknownTag,
    SecretstreamTrailingData,
    SecretstreamChunkTooLarge,
    SecretstreamUnsupportedVersion(u8),
    SecretstreamBadChunkLength,
    SignKeyInvalid,
    SignVerifyFailed,
    /// `--key` is not a typed key file (D-212): a raw 0.3.x/0.4.0 key or some other file.
    KeyFileNotTyped(PathBuf),
    KeyFileMalformed {
        path: PathBuf,
        kind: KeyKind,
    },
    KeyCheckMismatch {
        path: PathBuf,
        kind: KeyKind,
    },
    KeyKindMismatch {
        path: PathBuf,
        command: &'static str,
        found: KeyKind,
        expected: &'static [KeyKind],
    },
    UnknownKeyKind {
        value: String,
        suggestion: Option<&'static str>,
    },
    /// `key-import --kind` of a kind uacrypt 0.4 and older never wrote raw (m=431, T-338).
    KeyKindNotImportable(KeyKind),
    /// `key-import --kind sign*-public` given an old verifying-key file whose D-186 curve byte
    /// names another curve (or no known one).
    KeyImportCurveByte {
        path: PathBuf,
        kind: KeyKind,
        byte: u8,
    },
    BoxKeyInvalid,
    /// Carries the key's curve: a file sealed to the other curve's key fails here too.
    BoxOpenTruncated(&'static str),
    BoxOpenFailed(&'static str),
    BoxOpenUnsupportedVersion,
    /// `-` given to a path flag that is not stdin/stdout (T-260, D-217).
    StdioNotAccepted(&'static str),
    /// A secret key's `--out -` (R7).
    SecretKeyToStdout,
    ForceWithStdout,
    /// Binary `--out -` while stdout is a terminal.
    BinaryToTerminal,
    /// `inner` happened after output had already gone to stdout; exits with `inner`'s code.
    StdoutIncomplete(Box<CliError>),
    /// A passphrase is needed but stderr is not a terminal to ask on (T-262, D-219).
    PassphraseNoTerminal,
    /// Windows, inside mintty: the prompt would go to a hidden console (D-219).
    PassphraseMintty,
    PassphraseEmpty,
    PassphraseMismatch,
    PassphraseFileInvalid {
        path: PathBuf,
        problem: passphrase::FileProblem,
    },
    /// A passphrase file of another container version or KDF.
    PassphraseFormatUnsupported {
        version: u8,
        kdf: u8,
    },
    /// Argon2 costs other than the one preset `encrypt` writes - refused before any Argon2 work.
    PassphraseParamsUnsupported {
        m_cost: u32,
        t_cost: u32,
        p_cost: u8,
    },
    PassphraseWrong,
    /// Argon2 could not run (not enough memory for the preset).
    PassphraseDerive(String),
    /// `decrypt` of a key-encrypted file without `--key`.
    DecryptNeedsKey,
    /// `decrypt --key` of a passphrase-encrypted file.
    DecryptKeyForPassphraseFile,
    /// `decrypt --passphrase`: decrypt tells the two kinds of file apart by itself.
    PassphraseFlagOnDecrypt,
}

impl fmt::Display for CliError {
    // A flat enum-variant-to-message match, one line of real logic per arm - splitting it across
    // functions (the D-71 pattern used elsewhere in this file for line-count lints on genuine
    // control flow) would add indirection without clarity here, so this is the documented
    // exception instead, same posture as this project's other clippy quirk `#[allow]`s.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::UnknownCommand {
                command,
                suggestion,
            } => {
                write!(f, "unknown command: {command}")?;
                if let Some(s) = suggestion {
                    write!(f, " (did you mean `{s}`?)")?;
                }
                write!(f, " - run `uacrypt help` for the list of commands")
            }
            CliError::RemovedCommand {
                command,
                replacement,
            } => write!(
                f,
                "`{command}` was removed in uacrypt 0.5 - use `uacrypt {replacement}`, it reads \
                 the curve from the key"
            ),
            CliError::RemovedForgeableCmac => write!(
                f,
                "`kalyna-cmac` was removed in uacrypt 0.7: DSTU 7624 section 9 CMAC tags can be \
                 forged from chosen messages (docs/DECISIONS.md D-247). The construction stays in \
                 the dstu-core library (hazmat::kalyna_cmac) for interop with that text only"
            ),
            CliError::MovedToHazmat(name) => write!(
                f,
                "`{name}` moved in uacrypt 0.8 - use `uacrypt hazmat {name}` (a low-level command \
                 without misuse protection; see `uacrypt hazmat`)"
            ),
            CliError::MissingSubcommand(choices) => {
                write!(f, "missing subcommand: expected one of {choices}")
            }
            CliError::UnknownVariant(v) => write!(
                f,
                "unknown variant: {v} (expected one of 128-128, 128-256, 256-256, 256-512, 512-512)"
            ),
            CliError::MissingFlag(name) => write!(f, "missing required flag: --{name}"),
            CliError::UnknownFlag { flag, suggestion } => {
                write!(f, "unknown flag: {flag}")?;
                match suggestion {
                    Some(s) => write!(f, " (did you mean `{s}`?)"),
                    None => Ok(()),
                }
            }
            CliError::RepeatedFlag(flag) => write!(f, "{flag} given more than once"),
            CliError::MissingValue(flag) => write!(f, "{flag} needs a value"),
            CliError::FlagTakesNoValue(flag) => write!(f, "{flag} takes no value"),
            CliError::UnexpectedArgument(arg) => write!(
                f,
                "unexpected argument: {arg} - every input is a named flag, e.g. --in <path>; put a \
                 file name with spaces in quotes"
            ),
            CliError::InvalidIterations(v) => write!(f, "invalid --iterations value: {v}"),
            CliError::Io { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
            CliError::KeyFileExists(path) => write!(
                f,
                "{} already exists - refusing to overwrite a key file; delete it first if you really want a new key",
                path.display()
            ),
            CliError::OutputExists {
                path,
                same_as_input: false,
            } => write!(
                f,
                "{} already exists - pass --force to replace it",
                path.display()
            ),
            CliError::OutputExists {
                path,
                same_as_input: true,
            } => write!(
                f,
                "{} already exists and is the same file as --in - pass --force to replace it in place",
                path.display()
            ),
            CliError::OutputIsKeyFile { path, kind } => write!(
                f,
                "{} is a uacrypt {} - refusing to replace a key file, even with --force; delete it yourself if you really mean to",
                path.display(),
                keyfile::label(*kind)
            ),
            CliError::OutputUncheckable { path, message } => write!(
                f,
                "{} already exists and could not be read to check it is not a key file ({message}) - not replacing it",
                path.display()
            ),
            CliError::SameOutputPath(first, second) => {
                write!(f, "{first} and {second} name the same file")
            }
            CliError::MissingOneOf(one, other) => {
                write!(f, "missing required flag: --{one} (or --{other})")
            }
            CliError::ExclusiveFlags(one, other) => {
                write!(f, "--{one} and --{other} cannot be used together")
            }
            CliError::HashPathUnprintable(path) => write!(
                f,
                "{}: a path that is not UTF-8 or contains a control character cannot be \
                 written as a checksum line",
                path.display()
            ),
            CliError::HashCheckTooLarge { path, limit } => write!(
                f,
                "{}: checksum file is larger than {limit} bytes",
                path.display()
            ),
            CliError::HashCheckUtf16(path) => write!(
                f,
                "{}: checksum file is UTF-16 (Windows PowerShell 5.1 writes `>` that way); create \
                 it with PowerShell 7 or `cmd /c \"uacrypt hash --in <file> > <list>\"`",
                path.display()
            ),
            CliError::HashCheckEmpty(path) => {
                write!(f, "{}: no checksum lines", path.display())
            }
            CliError::HashCheckMalformed { path, line } => write!(
                f,
                "{}: line {line} is not `<64 hex digits><two spaces><path>`; nothing was checked",
                path.display()
            ),
            CliError::HashCheckFailed { failed, total } => write!(
                f,
                "{failed} of {total} listed files did NOT match or could not be read"
            ),
            CliError::WrongLength {
                what,
                expected,
                actual,
            } => {
                write!(f, "{what} must be exactly {expected} bytes, got {actual}")?;
                if matches!(what, LengthOf::Signature) {
                    f.write_str(
                        " - only `uacrypt sign` output can be checked, not a KEP signature \
                         (.p7s, .asice)",
                    )?;
                }
                Ok(())
            }
            CliError::EmptyInput(command) => write!(
                f,
                "{command}: --in is empty - DSTU 7624:2014 does not define this mode for an empty message"
            ),
            CliError::SignEmptyMessage => write!(
                f,
                "sign: the input is empty - DSTU 4145 signs only a non-empty message"
            ),
            CliError::PlaintextTooLong => write!(
                f,
                "input exceeds kalyna-ccm's sourced 255-byte limit (see hazmat::kalyna_ccm docs)"
            ),
            CliError::AadTooLong => write!(
                f,
                "--aad exceeds kalyna-ccm's sourced 255-byte limit (see hazmat::kalyna_ccm docs)"
            ),
            CliError::CcmVerifyFailed => {
                write!(f, "kalyna-ccm: authentication failed - ciphertext, tag, AAD, nonce, or key do not match")
            }
            CliError::GcmVerifyFailed => {
                write!(f, "kalyna-gcm: authentication failed - ciphertext, tag, AAD, nonce, or key do not match")
            }
            CliError::GmacVerifyFailed => {
                write!(f, "kalyna-gmac: authentication failed - message, tag, or key do not match")
            }
            CliError::KwInvalidLength => write!(
                f,
                "kalyna-kw: --in must be block-aligned and within the variant's MAX_R block limit (see hazmat::kalyna_kw docs)"
            ),
            CliError::KwChecksumMismatch => {
                write!(f, "kalyna-kw: unwrap failed - the recovered checksum block was not all-zero (wrong key or tampered input)")
            }
            CliError::XtsInvalidLength => {
                write!(f, "kalyna-xts: --in must be at least one block long")
            }
            CliError::Random(message) => write!(f, "failed to generate a random nonce: {message}"),
            CliError::SecretstreamTruncated => write!(
                f,
                "--in ends before a Final chunk was ever read - truncated or not real encrypt output"
            ),
            CliError::PassphraseNoTerminal => write!(
                f,
                "no terminal to ask for the passphrase on (stderr is not a terminal) - pass \
                 --passphrase-file <path>"
            ),
            CliError::PassphraseMintty => write!(
                f,
                "cannot ask for the passphrase inside mintty (Git Bash's window): the prompt \
                 would go to a hidden console - run `winpty uacrypt ...`, use cmd, PowerShell or \
                 Windows Terminal, or pass --passphrase-file <path>"
            ),
            CliError::PassphraseEmpty => write!(f, "the passphrase is empty"),
            CliError::PassphraseMismatch => write!(f, "the two passphrases do not match"),
            CliError::PassphraseFileInvalid { path, problem } => {
                let what = match problem {
                    passphrase::FileProblem::Empty => "is empty".to_string(),
                    passphrase::FileProblem::TooLong => format!(
                        "is longer than {} bytes - is it really a passphrase file?",
                        passphrase::MAX_FILE_BYTES
                    ),
                    passphrase::FileProblem::MoreThanOneLine => {
                        "has more than one line - it must hold only the passphrase".to_string()
                    }
                    passphrase::FileProblem::NotUtf8 => {
                        "is not UTF-8 text (saved as UTF-16?)".to_string()
                    }
                };
                write!(f, "--passphrase-file {}: {what}", path.display())
            }
            // `PK\x03\x04`: the first byte is this format's own (`P`), the next two are a ZIP's.
            CliError::PassphraseFormatUnsupported {
                version: b'K',
                kdf: 3,
            } => write!(
                f,
                "decrypt: --in is a ZIP-based file (.zip, .asice, .docx, .xlsx), not an \
                 `uacrypt encrypt` output - it is not encrypted by uacrypt, open it with its own \
                 program"
            ),
            CliError::PassphraseFormatUnsupported { version, kdf } => write!(
                f,
                "decrypt: --in is a passphrase file of an unsupported kind (container version \
                 {version}, KDF {kdf}) - made by a newer uacrypt, or damaged"
            ),
            CliError::PassphraseParamsUnsupported {
                m_cost,
                t_cost,
                p_cost,
            } => write!(
                f,
                "decrypt: unsupported passphrase parameters in --in (Argon2id m={m_cost} KiB, \
                 t={t_cost}, p={p_cost}) - this build reads only the ones it writes; damaged, or \
                 made by another uacrypt version"
            ),
            CliError::PassphraseWrong => write!(
                f,
                "decrypt: wrong passphrase, or --in was changed after it was encrypted"
            ),
            CliError::PassphraseDerive(message) => {
                write!(f, "cannot derive the key from the passphrase: {message}")
            }
            CliError::DecryptNeedsKey => write!(
                f,
                "decrypt: --in was encrypted with a key file, not a passphrase - pass --key <path>"
            ),
            CliError::DecryptKeyForPassphraseFile => write!(
                f,
                "decrypt: --in was encrypted with a passphrase, not a key file - drop --key (you \
                 will be asked for the passphrase) or pass --passphrase-file <path>"
            ),
            CliError::PassphraseFlagOnDecrypt => write!(
                f,
                "decrypt takes no --passphrase: it finds out from --in itself and asks when \
                 needed (or pass --passphrase-file <path>)"
            ),
            CliError::SecretstreamVerifyFailed => write!(
                f,
                "decrypt: authentication failed - --in, --key, or the file itself do not match"
            ),
            CliError::SecretstreamUnknownTag => {
                write!(f, "decrypt: unrecognized chunk tag in --in - not real encrypt output")
            }
            CliError::SecretstreamTrailingData => write!(
                f,
                "decrypt: extra data found in --in after the final chunk - not real encrypt output"
            ),
            CliError::SecretstreamChunkTooLarge => write!(
                f,
                "decrypt: a chunk length in --in exceeds this build's maximum chunk size - not real encrypt output"
            ),
            // 0xFF/0xFE/0xEF start a UTF-16/UTF-8 byte-order mark: measured 2026-09-24, Windows
            // PowerShell 5.1's `>` re-encodes binary stdout as UTF-16LE (D-217).
            CliError::SecretstreamUnsupportedVersion(v @ (0xef | 0xfe | 0xff)) => write!(
                f,
                "decrypt: --in starts with byte {v:#04x}, like a text byte-order mark - it was \
                 probably saved through Windows PowerShell 5.1's `>` or a text pipe, which \
                 corrupts binary data; encrypt again with --out <file>, or use PowerShell 7 or cmd"
            ),
            // A DER `SEQUENCE`: a CMS signature or a key container.
            CliError::SecretstreamUnsupportedVersion(0x30) => write!(
                f,
                "decrypt: --in is not an `uacrypt encrypt` output - it looks like a .p7s \
                 signature or a key container (DER), which uacrypt does not read"
            ),
            CliError::SecretstreamUnsupportedVersion(v) => write!(
                f,
                "decrypt: unsupported stream format version {v} in --in - this build reads version {} only; files from uacrypt 0.3.x and earlier cannot be read",
                dstu_core::crypto_secretstream::FORMAT_VERSION
            ),
            CliError::SecretstreamBadChunkLength => write!(
                f,
                "decrypt: a non-final chunk in --in is not exactly {SECRETSTREAM_CHUNK_BYTES} bytes - not real encrypt output"
            ),
            CliError::SignKeyInvalid => write!(
                f,
                "--key is not a valid signing key (must be nonzero and less than the curve order - see uacrypt sign-keygen/sign-keygen431/sign-keygen163)"
            ),
            CliError::SignVerifyFailed => write!(
                f,
                "verify: signature does not verify - message, signature, or key do not match"
            ),
            CliError::KeyFileNotTyped(path) => write!(
                f,
                "{} is not a uacrypt key file - a raw key file from uacrypt 0.4 or older can be converted with `uacrypt key-import`; KEP keys (Key-6.dat, .jks, .pfx) are not supported",
                path.display()
            ),
            CliError::KeyFileMalformed { path, kind } => write!(
                f,
                "{} starts like a {} but is not a well-formed key line (`{}:<{} hex digits>:<8 hex digits>`)",
                path.display(),
                keyfile::label(*kind),
                kind.prefix(),
                2 * kind.key_len()
            ),
            CliError::KeyCheckMismatch { path, kind } => write!(
                f,
                "{} is damaged: its check value does not match the {} it holds (edited or mistyped?)",
                path.display(),
                keyfile::label(*kind)
            ),
            CliError::KeyKindMismatch {
                path,
                command,
                found,
                expected,
            } => {
                let wanted: Vec<&str> = expected.iter().map(|k| keyfile::label(*k)).collect();
                write!(
                    f,
                    "{} is a {}, but {command} needs a {} - {}",
                    path.display(),
                    keyfile::label(*found),
                    wanted.join(" or a "),
                    keyfile::wrong_kind_hint(expected)
                )
            }
            CliError::KeyImportCurveByte { path, kind, byte } => write!(
                f,
                "{} starts with curve byte 0x{byte:02x}, but a raw {} file starts with 0x{:02x} - check --kind",
                path.display(),
                keyfile::label(*kind),
                if *kind == KeyKind::Sign163Public {
                    dstu_core::crypto_sign::CurveId::M163.to_byte()
                } else {
                    dstu_core::crypto_sign::CurveId::M257.to_byte()
                }
            ),
            CliError::UnknownKeyKind { value, suggestion } => {
                write!(f, "unknown key kind: {value}")?;
                if let Some(s) = suggestion {
                    write!(f, " (did you mean `{s}`?)")?;
                }
                write!(f, " - expected one of {}", KEY_KINDS.join(", "))
            }
            CliError::KeyKindNotImportable(kind) => write!(
                f,
                "uacrypt 0.4 and older never wrote {} keys, so there is nothing to import - make one with `{}`",
                kind.name(),
                keyfile::made_by(*kind)
            ),
            CliError::BoxKeyInvalid => write!(
                f,
                "--key is not a valid crypto_box key (see uacrypt box-keygen/box-pubkey)"
            ),
            CliError::BoxOpenTruncated(curve) => write!(
                f,
                "box-open: --in is too short to be real box-seal output for this {curve} key"
            ),
            CliError::BoxOpenFailed(curve) => write!(
                f,
                "box-open: authentication failed - --in was not sealed to this {curve} key, or it was modified"
            ),
            CliError::BoxOpenUnsupportedVersion => write!(
                f,
                "box-open: --in is in a different format version, not a version-3 box - an \
                 `encrypt` output (open it with `decrypt`), or a box from uacrypt 0.3.x or 0.4-0.6 \
                 (uacrypt 0.7.x opens 0.4-0.6 boxes), or not a uacrypt file at all"
            ),
            CliError::StdioNotAccepted(flag) => write!(
                f,
                "{flag} does not accept `-` (stdin/stdout); for a file named `-`, write ./-"
            ),
            CliError::SecretKeyToStdout => write!(
                f,
                "a secret key is never written to stdout - pass a file path to --out"
            ),
            CliError::ForceWithStdout => {
                write!(f, "--force has no effect with --out - (stdout); remove it")
            }
            CliError::BinaryToTerminal => write!(
                f,
                "refusing to write binary output to a terminal - redirect it (> file, | command) \
                 or pass a file path to --out"
            ),
            CliError::StdoutIncomplete(inner) => write!(
                f,
                "{inner}; the output already written to stdout is INCOMPLETE - discard it"
            ),
        }
    }
}

impl CliError {
    /// The process exit status for this error (`docs/CLI.md` "Exit status", `docs/DECISIONS.md`
    /// D-211): 1 = the input data was checked and rejected, 2 = the command line is wrong,
    /// 3 = a file or key could not be used. Exhaustive on purpose - a new variant must be
    /// classified here to compile.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        const REJECTED: u8 = 1;
        const USAGE: u8 = 2;
        const FILE_OR_KEY: u8 = 3;
        match self {
            CliError::UnknownCommand { .. }
            | CliError::RemovedCommand { .. }
            | CliError::RemovedForgeableCmac
            | CliError::MovedToHazmat(_)
            | CliError::MissingSubcommand(_)
            | CliError::UnknownVariant(_)
            | CliError::MissingFlag(_)
            | CliError::UnknownFlag { .. }
            | CliError::RepeatedFlag(_)
            | CliError::MissingValue(_)
            | CliError::FlagTakesNoValue(_)
            | CliError::UnexpectedArgument(_)
            | CliError::InvalidIterations(_)
            | CliError::UnknownKeyKind { .. }
            | CliError::KeyKindNotImportable(_)
            | CliError::SameOutputPath(..)
            | CliError::MissingOneOf(..)
            | CliError::ExclusiveFlags(..)
            | CliError::HashPathUnprintable(_)
            | CliError::StdioNotAccepted(_)
            | CliError::SecretKeyToStdout
            | CliError::ForceWithStdout
            | CliError::BinaryToTerminal
            | CliError::PassphraseNoTerminal
            | CliError::PassphraseMintty
            | CliError::PassphraseEmpty
            | CliError::PassphraseMismatch
            | CliError::DecryptNeedsKey
            | CliError::DecryptKeyForPassphraseFile
            | CliError::PassphraseFlagOnDecrypt => USAGE,
            CliError::StdoutIncomplete(inner) => inner.exit_code(),
            CliError::Io { .. }
            | CliError::KeyFileExists(_)
            | CliError::OutputExists { .. }
            | CliError::OutputIsKeyFile { .. }
            | CliError::OutputUncheckable { .. }
            | CliError::Random(_)
            | CliError::SignKeyInvalid
            | CliError::KeyFileNotTyped(_)
            | CliError::KeyFileMalformed { .. }
            | CliError::KeyCheckMismatch { .. }
            | CliError::KeyKindMismatch { .. }
            | CliError::KeyImportCurveByte { .. }
            | CliError::BoxKeyInvalid
            | CliError::PassphraseFileInvalid { .. }
            | CliError::PassphraseDerive(_) => FILE_OR_KEY,
            CliError::WrongLength { what, .. } => match what {
                LengthOf::Key
                | LengthOf::Nonce
                | LengthOf::Tweak
                | LengthOf::Iv
                | LengthOf::SigningKey
                | LengthOf::VerifyingKey
                | LengthOf::BoxSecretKey
                | LengthOf::BoxPublicKey
                | LengthOf::Box384SecretKey
                | LengthOf::Box384PublicKey
                | LengthOf::Box512SecretKey
                | LengthOf::Box512PublicKey => FILE_OR_KEY,
                LengthOf::InputBlock | LengthOf::Signature | LengthOf::Tag => REJECTED,
            },
            CliError::EmptyInput(_)
            | CliError::SignEmptyMessage
            | CliError::PlaintextTooLong
            | CliError::AadTooLong
            | CliError::CcmVerifyFailed
            | CliError::GcmVerifyFailed
            | CliError::GmacVerifyFailed
            | CliError::KwInvalidLength
            | CliError::KwChecksumMismatch
            | CliError::XtsInvalidLength
            | CliError::SecretstreamTruncated
            | CliError::SecretstreamVerifyFailed
            | CliError::SecretstreamUnknownTag
            | CliError::SecretstreamTrailingData
            | CliError::SecretstreamChunkTooLarge
            | CliError::SecretstreamUnsupportedVersion(_)
            | CliError::SecretstreamBadChunkLength
            | CliError::SignVerifyFailed
            | CliError::BoxOpenTruncated(_)
            | CliError::BoxOpenFailed(_)
            | CliError::BoxOpenUnsupportedVersion
            | CliError::HashCheckTooLarge { .. }
            | CliError::HashCheckEmpty(_)
            | CliError::HashCheckUtf16(_)
            | CliError::HashCheckMalformed { .. }
            | CliError::HashCheckFailed { .. }
            | CliError::PassphraseFormatUnsupported { .. }
            | CliError::PassphraseParamsUnsupported { .. }
            | CliError::PassphraseWrong => REJECTED,
        }
    }
}

impl From<dstu_core::hazmat::kalyna_gcm::GcmError> for CliError {
    fn from(err: dstu_core::hazmat::kalyna_gcm::GcmError) -> Self {
        match err {
            dstu_core::hazmat::kalyna_gcm::GcmError::EmptyInput => Self::EmptyInput("kalyna-gcm"),
            dstu_core::hazmat::kalyna_gcm::GcmError::InvalidLength
            | dstu_core::hazmat::kalyna_gcm::GcmError::TagMismatch => Self::GcmVerifyFailed,
        }
    }
}

impl From<dstu_core::hazmat::kalyna_gmac::GmacError> for CliError {
    fn from(err: dstu_core::hazmat::kalyna_gmac::GmacError) -> Self {
        match err {
            dstu_core::hazmat::kalyna_gmac::GmacError::EmptyMessage => {
                Self::EmptyInput("kalyna-gmac")
            }
            dstu_core::hazmat::kalyna_gmac::GmacError::InvalidLength
            | dstu_core::hazmat::kalyna_gmac::GmacError::TagMismatch => Self::GmacVerifyFailed,
        }
    }
}

impl From<dstu_core::hazmat::kalyna_ccm::CcmError> for CliError {
    fn from(err: dstu_core::hazmat::kalyna_ccm::CcmError) -> Self {
        match err {
            dstu_core::hazmat::kalyna_ccm::CcmError::EmptyPlaintext => {
                Self::EmptyInput("kalyna-ccm")
            }
            dstu_core::hazmat::kalyna_ccm::CcmError::PlaintextTooLong => Self::PlaintextTooLong,
            dstu_core::hazmat::kalyna_ccm::CcmError::AadTooLong => Self::AadTooLong,
            dstu_core::hazmat::kalyna_ccm::CcmError::TagMismatch => Self::CcmVerifyFailed,
        }
    }
}

impl From<dstu_core::crypto_secretstream::FileError> for CliError {
    fn from(err: dstu_core::crypto_secretstream::FileError) -> Self {
        use dstu_core::crypto_secretstream::FileError;
        match err {
            FileError::UnsupportedVersion(v) => Self::SecretstreamUnsupportedVersion(v),
            FileError::Truncated => Self::SecretstreamTruncated,
            FileError::ChunkTooLarge(_) => Self::SecretstreamChunkTooLarge,
            FileError::BadChunkLength(_) => Self::SecretstreamBadChunkLength,
            FileError::UnknownTag => Self::SecretstreamUnknownTag,
            FileError::TrailingData => Self::SecretstreamTrailingData,
            FileError::Auth => Self::SecretstreamVerifyFailed,
            FileError::Random(e) => Self::Random(e.to_string()),
            FileError::InvalidLength | FileError::Finished | FileError::CounterExhausted => {
                unreachable!(
                    "uacrypt feeds exactly next_len() bytes into CHUNK_BYTES buffers, stops at \
                     the first error or finish, and cannot reach 2^64 - 1 chunks of 8 KiB"
                )
            }
        }
    }
}

impl From<dstu_core::crypto_secretstream::SecretstreamError> for CliError {
    fn from(err: dstu_core::crypto_secretstream::SecretstreamError) -> Self {
        use dstu_core::crypto_secretstream::SecretstreamError;
        match err {
            SecretstreamError::TagMismatch => Self::SecretstreamVerifyFailed,
            SecretstreamError::UnknownTag => Self::SecretstreamUnknownTag,
            SecretstreamError::Random(e) => Self::Random(e.to_string()),
            SecretstreamError::InvalidLength
            | SecretstreamError::StreamFinalized
            | SecretstreamError::CounterExhausted => unreachable!(
                "uacrypt always supplies matching buffer lengths, never calls push/pull again \
                 after a Final chunk, and cannot reach 2^64 - 1 chunks of 8 KiB"
            ),
        }
    }
}

/// The five Kalyna block/key-size variants (`docs/DECISIONS.md` D-13), addressed the same way
/// `oracles/kalyna-reference`'s own `KalynaInit(block_bits, key_bits)` and this project's
/// differential harnesses already do: `"<block_bits>-<key_bits>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KalynaVariant {
    K128_128,
    K128_256,
    K256_256,
    K256_512,
    K512_512,
}

impl KalynaVariant {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "128-128" => Some(Self::K128_128),
            "128-256" => Some(Self::K128_256),
            "256-256" => Some(Self::K256_256),
            "256-512" => Some(Self::K256_512),
            "512-512" => Some(Self::K512_512),
            _ => None,
        }
    }

    #[must_use]
    pub fn key_len(self) -> usize {
        match self {
            Self::K128_128 => 16,
            Self::K128_256 | Self::K256_256 => 32,
            Self::K256_512 | Self::K512_512 => 64,
        }
    }

    #[must_use]
    pub fn block_len(self) -> usize {
        match self {
            Self::K128_128 | Self::K128_256 => 16,
            Self::K256_256 | Self::K256_512 => 32,
            Self::K512_512 => 64,
        }
    }

    /// CCM authentication tag length in bytes for this variant - see
    /// `hazmat::kalyna_ccm`'s per-variant `(ccm_nb, q)` constants (cross-oracle-vector-confirmed,
    /// not chosen by this CLI).
    #[must_use]
    pub fn ccm_tag_len(self) -> usize {
        match self {
            Self::K128_128 | Self::K128_256 | Self::K256_256 => 16,
            Self::K256_512 => 32,
            Self::K512_512 => 64,
        }
    }
}

/// One block op (encrypt or decrypt), `iterations` times over the same in-memory key/block -
/// `iterations - 1` of those are purely for timing (the loop's final output is what gets
/// returned/written). `raw_schedule` selects which of `dstu_core`'s two Kalyna APIs is exercised:
/// the raw one-shot functions (`key_expand` redone every iteration) or `ExpandedKey` (`key_expand`
/// once, reused) - see `docs/DECISIONS.md` D-29 for why both numbers matter.
fn run_block_op(
    variant: KalynaVariant,
    key: &[u8],
    block: &[u8],
    decrypt: bool,
    iterations: u32,
    raw_schedule: bool,
) -> (Vec<u8>, std::time::Duration) {
    macro_rules! run_variant {
        ($plain:ty, $expanded:ty, $key_len:literal, $block_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(key);
            let mut block_arr = [0u8; $block_len];
            block_arr.copy_from_slice(block);

            let start = Instant::now();
            let out = if raw_schedule {
                let mut out = [0u8; $block_len];
                for _ in 0..iterations {
                    out = if decrypt {
                        <$plain>::decrypt(&key_arr, &block_arr)
                    } else {
                        <$plain>::encrypt(&key_arr, &block_arr)
                    };
                }
                out
            } else {
                let expanded = <$expanded>::new(&key_arr);
                let mut out = [0u8; $block_len];
                for _ in 0..iterations {
                    out = if decrypt {
                        expanded.decrypt_block(&block_arr)
                    } else {
                        expanded.encrypt_block(&block_arr)
                    };
                }
                out
            };
            let elapsed = start.elapsed();
            (out.to_vec(), elapsed)
        }};
    }

    match variant {
        KalynaVariant::K128_128 => {
            run_variant!(Kalyna128_128, Kalyna128_128ExpandedKey, 16, 16)
        }
        KalynaVariant::K128_256 => {
            run_variant!(Kalyna128_256, Kalyna128_256ExpandedKey, 32, 16)
        }
        KalynaVariant::K256_256 => {
            run_variant!(Kalyna256_256, Kalyna256_256ExpandedKey, 32, 32)
        }
        KalynaVariant::K256_512 => {
            run_variant!(Kalyna256_512, Kalyna256_512ExpandedKey, 64, 32)
        }
        KalynaVariant::K512_512 => {
            run_variant!(Kalyna512_512, Kalyna512_512ExpandedKey, 64, 64)
        }
    }
}

/// Generic `--flag value` scanner shared by every `parse_*_args` function below (T-188 -
/// `SonarCloud`'s duplicated-lines Quality Gate flagged ~918 duplicated lines/34 groups from
/// copy-pasted per-command scanning loops that were otherwise identical apart from which flags/
/// types each command needs). Each `parse_*_args` function still owns its own flag list and which
/// fields are required - this only replaces the "scan tokens left to right, split into flag/value
/// pairs, reject anything unrecognized" mechanics every one of them used to hand-roll.
struct ArgScanner {
    values: HashMap<&'static str, String>,
    flags: HashMap<&'static str, bool>,
}

impl ArgScanner {
    /// `value_flags` each take one value, either as the next argument or as `--flag=value`;
    /// `bool_flags` take none. Strict by design (`docs/TASKS.md` T-255, rule R4): a repeated flag,
    /// a missing or empty value, a value on a bool flag, an unknown flag (with a "did you mean"
    /// suggestion) and a bare positional argument are all usage errors. A separate value that
    /// starts with `--` is read as a forgotten value, not a path (`--key --in x`); a path that
    /// really starts with `--` is still reachable as `--in=--x`. Returns the first problem found
    /// scanning left to right.
    fn scan(
        args: &[String],
        value_flags: &[&'static str],
        bool_flags: &[&'static str],
    ) -> Result<Self, CliError> {
        let mut values = HashMap::new();
        let mut flags: HashMap<&'static str, bool> =
            bool_flags.iter().map(|f| (*f, false)).collect();
        let mut i = 0;
        while i < args.len() {
            let token = args[i].as_str();
            let (name, inline) = match token.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n, Some(v)),
                _ => (token, None),
            };
            if let Some(&flag) = bool_flags.iter().find(|f| **f == name) {
                if inline.is_some() {
                    return Err(CliError::FlagTakesNoValue(flag));
                }
                if flags.insert(flag, true) == Some(true) {
                    return Err(CliError::RepeatedFlag(flag));
                }
                i += 1;
            } else if let Some(&flag) = value_flags.iter().find(|f| **f == name) {
                let value = if let Some(v) = inline {
                    i += 1;
                    v
                } else {
                    i += 2;
                    match args.get(i - 1) {
                        Some(v) if !v.starts_with("--") => v.as_str(),
                        _ => "",
                    }
                };
                if value.is_empty() {
                    return Err(CliError::MissingValue(flag));
                }
                if values.insert(flag, value.to_string()).is_some() {
                    return Err(CliError::RepeatedFlag(flag));
                }
            } else if token.starts_with('-') && token != "-" {
                let candidates = value_flags.iter().chain(bool_flags).copied();
                return Err(CliError::UnknownFlag {
                    flag: name.to_string(),
                    suggestion: suggest(name, candidates.chain(["--help"])),
                });
            } else {
                return Err(CliError::UnexpectedArgument(token.to_string()));
            }
        }
        Ok(Self { values, flags })
    }

    /// A file path; `-` is refused, so it can never silently name a file called `-` (T-260).
    fn path(&self, flag: &'static str) -> Result<PathBuf, CliError> {
        self.path_opt(flag)?
            .ok_or(CliError::MissingFlag(&flag[2..]))
    }

    fn path_opt(&self, flag: &'static str) -> Result<Option<PathBuf>, CliError> {
        match self.values.get(flag).map(String::as_str) {
            Some("-") => Err(CliError::StdioNotAccepted(flag)),
            value => Ok(value.map(PathBuf::from)),
        }
    }

    /// A path, or stdin for `-` - the only place a `-` becomes stdin (T-260, D-217).
    fn input(&self, flag: &'static str) -> Result<Source, CliError> {
        match self.values.get(flag).map(String::as_str) {
            Some("-") => Ok(Source::Stdin),
            _ => self.path(flag).map(Source::File),
        }
    }

    /// A path, or stdout for `-`.
    fn output(&self, flag: &'static str) -> Result<Sink, CliError> {
        match self.values.get(flag).map(String::as_str) {
            Some("-") => Ok(Sink::Stdout),
            _ => self.path(flag).map(Sink::File),
        }
    }

    /// A secret key's output path: `-` is refused with R7's own message.
    fn secret_key_path(&self, flag: &'static str) -> Result<PathBuf, CliError> {
        match self.values.get(flag).map(String::as_str) {
            Some("-") => Err(CliError::SecretKeyToStdout),
            _ => self.path(flag),
        }
    }

    /// `--out` plus `--force`; `--force` with stdout is a usage error (R4).
    fn output_and_force(&self) -> Result<(Sink, bool), CliError> {
        let out = self.output("--out")?;
        let force = self.bool_flag("--force");
        if force && out == Sink::Stdout {
            return Err(CliError::ForceWithStdout);
        }
        Ok((out, force))
    }

    fn variant<T>(&self, parse: impl FnOnce(&str) -> Option<T>) -> Result<T, CliError> {
        let v = self
            .values
            .get("--variant")
            .ok_or(CliError::MissingFlag("variant"))?;
        parse(v).ok_or_else(|| CliError::UnknownVariant(v.clone()))
    }

    fn iterations(&self) -> Result<u32, CliError> {
        match self.values.get("--iterations") {
            Some(v) => v
                .parse()
                .map_err(|_| CliError::InvalidIterations(v.clone())),
            None => Ok(1),
        }
    }

    fn key_kind(&self) -> Result<KeyKind, CliError> {
        let v = self
            .values
            .get("--kind")
            .ok_or(CliError::MissingFlag("kind"))?;
        KeyKind::from_name(v).ok_or_else(|| CliError::UnknownKeyKind {
            value: v.clone(),
            suggestion: suggest(v, KEY_KINDS.iter().copied()),
        })
    }

    fn bool_flag(&self, flag: &'static str) -> bool {
        *self.flags.get(flag).unwrap_or(&false)
    }
}

/// The candidate closest to `input`, if it is close enough to be a plausible typo: at most
/// one edit per three characters of `input` (ignoring leading dashes), minimum one. Ties go to the
/// earliest candidate.
fn suggest<'a>(input: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let limit = (input.trim_start_matches('-').len() / 3).max(1);
    candidates
        .into_iter()
        .map(|c| (edit_distance(input, c), c))
        .filter(|&(d, _)| d <= limit)
        .min_by_key(|&(d, _)| d)
        .map(|(_, c)| c)
}

/// Optimal-string-alignment distance (Levenshtein plus adjacent transposition, so `encrpyt` is
/// one edit from `encrypt`), iterative over three rows. Byte-wise: every name it compares against
/// is ASCII.
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut before_prev = vec![0usize; b.len() + 1];
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut d = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i >= 2 && j >= 2 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(before_prev[j - 2] + 1);
            }
            cur[j] = d;
        }
        std::mem::swap(&mut before_prev, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

#[derive(Debug, PartialEq, Eq)]
pub struct BlockArgs {
    pub variant: KalynaVariant,
    pub key_path: PathBuf,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub iterations: u32,
    pub raw_schedule: bool,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-block encrypt`/`decrypt`'s own flags (`--variant`/`--key`/`--in`/`--out`
/// required, `--iterations`/`--raw-schedule` optional) - `args` excludes the command name itself.
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] for an absent required flag, [`CliError::UnknownVariant`] for
/// an unrecognized `--variant` value, [`CliError::InvalidIterations`] for a non-numeric
/// `--iterations` value, or [`CliError::UnknownFlag`] for any other unrecognized token.
pub fn parse_block_args(args: &[String]) -> Result<BlockArgs, CliError> {
    let scanner = ArgScanner::scan(args, BLOCK_FLAGS.values, BLOCK_FLAGS.bools)?;
    Ok(BlockArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        iterations: scanner.iterations()?,
        raw_schedule: scanner.bool_flag("--raw-schedule"),
        force: scanner.bool_flag("--force"),
    })
}

fn read_exact_file(
    path: &PathBuf,
    what: LengthOf,
    expected_len: usize,
) -> Result<Vec<u8>, CliError> {
    let bytes = std::fs::read(path).map_err(|e| CliError::Io {
        path: path.clone(),
        message: e.to_string(),
    })?;
    if bytes.len() != expected_len {
        return Err(CliError::WrongLength {
            what,
            expected: expected_len,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Runs `kalyna-block encrypt`/`decrypt`: reads `--key`/`--in`, performs the op (`iterations`
/// times if given, for benchmarking), writes the final result to `--out`, and prints iteration
/// timing to stderr when `iterations > 1`.
///
/// # Errors
///
/// Returns [`CliError::Io`] if the key/input file can't be read or the output file can't be
/// written, or [`CliError::WrongLength`] if the key or input file isn't exactly the variant's
/// expected length.
pub fn run_block_command(decrypt: bool, args: &BlockArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    check_outputs(&[("--out", &args.out_path)], &[("--key", &args.key_path)])?;
    let (out, out_file) = OutputFile::create(&args.out_path, Some(&args.in_path), args.force)?;
    let expected_in_len = args.variant.block_len();
    let input = read_exact_file(&args.in_path, LengthOf::InputBlock, expected_in_len)?;

    let (output, elapsed) = run_block_op(
        args.variant,
        &key,
        &input,
        decrypt,
        args.iterations.max(1),
        args.raw_schedule,
    );

    out.write_all_and_commit(out_file, &output)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} schedule={} total_ns={} per_op_ns={}",
            args.iterations,
            if args.raw_schedule { "raw" } else { "cached" },
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct CcmArgs {
    pub variant: KalynaVariant,
    pub key_path: PathBuf,
    /// Output path on `encrypt` (a fresh random nonce is generated and written here, `docs/DECISIONS.md`
    /// D-40), input path on `decrypt` (must be the value `encrypt` produced).
    pub nonce_path: PathBuf,
    pub aad_path: Option<PathBuf>,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub tag_path: PathBuf,
    /// (benchmarking only, `docs/TASKS.md` T-120) repeats seal/open `iterations` times over the same
    /// in-memory buffer before writing the final result - same convention as [`BlockArgs`].
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-ccm encrypt`/`decrypt`'s flags: `--variant`/`--key`/`--nonce`/`--in`/`--out`/
/// `--tag` required, `--aad`/`--iterations` optional (an empty AAD is used if omitted). `--nonce`
/// is always required as a *path* by the parser, but [`run_ccm_command`] treats it as an output on
/// encrypt and an input on decrypt - see [`CcmArgs::nonce_path`].
///
/// # Errors
///
/// Same cases as [`parse_block_args`], plus `--nonce`/`--tag` sharing `--key`'s missing-flag
/// handling.
pub fn parse_ccm_args(args: &[String]) -> Result<CcmArgs, CliError> {
    let scanner = ArgScanner::scan(args, KALYNA_AEAD_FLAGS.values, KALYNA_AEAD_FLAGS.bools)?;
    Ok(CcmArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        nonce_path: scanner.path("--nonce")?,
        aad_path: scanner.path_opt("--aad")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        tag_path: scanner.path("--tag")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Runs `kalyna-ccm encrypt`/`decrypt` - see `hazmat::kalyna_ccm`'s module doc comment for the
/// construction's status (D-205) and its 255-byte plaintext/AAD limit. Encrypt writes
/// ciphertext to `--out`, the authentication tag to `--tag`, **and a freshly-generated random
/// nonce to `--nonce`** (separate files - this CLI does not invent its own combined wire format).
/// `--nonce` is an *output* on encrypt, not an input: per `docs/DECISIONS.md` D-40, the nonce is never
/// caller-supplied here, so there is nothing for a caller to accidentally reuse across two
/// encryptions under the same key. Decrypt reads `--nonce` (the value encrypt produced) and
/// `--tag`, verifies before writing anything, and returns [`CliError::CcmVerifyFailed`] without
/// touching `--out` on failure.
///
/// # Errors
///
/// Returns [`CliError::Io`]/[`CliError::WrongLength`] for file problems (key/nonce/tag must be
/// exactly the variant's expected length on decrypt), [`CliError::PlaintextTooLong`]/
/// [`CliError::AadTooLong`] if `--in`/`--aad` exceed the sourced limit, [`CliError::Random`] if the
/// OS CSPRNG fails on encrypt, or [`CliError::CcmVerifyFailed`] if `decrypt` fails to authenticate.
pub fn run_ccm_command(decrypt: bool, args: &CcmArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    let ((out, out_file), nonce_out, tag_out) = reserve_aead_outputs(
        decrypt,
        [&args.key_path, &args.nonce_path, &args.tag_path],
        &args.in_path,
        &args.out_path,
        args.force,
    )?;
    let nonce = if decrypt {
        read_exact_file(&args.nonce_path, LengthOf::Nonce, args.variant.block_len())?
    } else {
        let mut generated = vec![0u8; args.variant.block_len()];
        dstu_core::randombytes::randombytes_buf(&mut generated)
            .map_err(|e| CliError::Random(e.to_string()))?;
        generated
    };
    let aad = match &args.aad_path {
        Some(path) => std::fs::read(path).map_err(|e| CliError::Io {
            path: path.clone(),
            message: e.to_string(),
        })?,
        None => Vec::new(),
    };
    let input = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;

    let iterations = args.iterations.max(1);
    macro_rules! run_ccm_variant {
        ($cipher:ty, $key_len:literal, $block_len:literal, $tag_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let mut nonce_arr = [0u8; $block_len];
            nonce_arr.copy_from_slice(&nonce);
            let cipher = <$cipher>::new(&key_arr);

            let tag_in = if decrypt {
                let tag = read_exact_file(&args.tag_path, LengthOf::Tag, $tag_len)?;
                let mut tag_arr = [0u8; $tag_len];
                tag_arr.copy_from_slice(&tag);
                Some(tag_arr)
            } else {
                None
            };

            let start = std::time::Instant::now();
            let mut buf = input.clone();
            let mut tag_out = None;
            for _ in 0..iterations {
                buf = input.clone();
                if decrypt {
                    cipher.open_in_place(&nonce_arr, &aad, &mut buf, tag_in.as_ref().unwrap())?;
                } else {
                    let tag = cipher.seal_in_place(&nonce_arr, &aad, &mut buf)?;
                    tag_out = Some(tag.to_vec());
                }
            }
            let elapsed = start.elapsed();
            (buf, tag_out, elapsed)
        }};
    }

    let (output, tag, elapsed) = match args.variant {
        KalynaVariant::K128_128 => run_ccm_variant!(Kalyna128_128Ccm, 16, 16, 16),
        KalynaVariant::K128_256 => run_ccm_variant!(Kalyna128_256Ccm, 32, 16, 16),
        KalynaVariant::K256_256 => run_ccm_variant!(Kalyna256_256Ccm, 32, 32, 16),
        KalynaVariant::K256_512 => run_ccm_variant!(Kalyna256_512Ccm, 64, 32, 32),
        KalynaVariant::K512_512 => run_ccm_variant!(Kalyna512_512Ccm, 64, 64, 64),
    };

    out.write_all_and_commit(out_file, &output)?;
    if let (Some(tag), Some((tag_out, tag_file))) = (tag, tag_out) {
        tag_out.write_all_and_commit(tag_file, &tag)?;
    }
    if let Some((nonce_out, nonce_file)) = nonce_out {
        nonce_out.write_all_and_commit(nonce_file, &nonce)?;
    }

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} total_ns={} per_op_ns={}",
            args.iterations,
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct GcmArgs {
    pub variant: KalynaVariant,
    /// encrypt: OUTPUT, a fresh random nonce is generated and written here. decrypt: INPUT, must
    /// be the nonce file `encrypt` produced - same convention as [`CcmArgs::nonce_path`] (D-40).
    pub key_path: PathBuf,
    pub nonce_path: PathBuf,
    pub aad_path: Option<PathBuf>,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    /// Always the variant's full block length (no `--tag-len` knob) - `hazmat::kalyna_gcm` allows
    /// a caller-truncated tag, but this benchmark CLI doesn't expose that choice (D-47's "delete
    /// the knob", same call `crypto_secretbox` already made for its own fixed-length tag).
    pub tag_path: PathBuf,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-gcm encrypt`/`decrypt`'s flags - same shape as [`parse_ccm_args`].
///
/// # Errors
///
/// Same cases as [`parse_ccm_args`].
pub fn parse_gcm_args(args: &[String]) -> Result<GcmArgs, CliError> {
    let scanner = ArgScanner::scan(args, KALYNA_AEAD_FLAGS.values, KALYNA_AEAD_FLAGS.bools)?;
    Ok(GcmArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        nonce_path: scanner.path("--nonce")?,
        aad_path: scanner.path_opt("--aad")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        tag_path: scanner.path("--tag")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Runs `kalyna-gcm encrypt`/`decrypt` - `hazmat::kalyna_gcm`, benchmark-scoped like
/// [`run_ccm_command`] (`docs/DECISIONS.md` D-31/D-71). Unlike `kalyna-ccm`, GCM has no sourced
/// plaintext/AAD length cap.
///
/// # Errors
///
/// Same cases as [`run_ccm_command`], plus [`CliError::GcmVerifyFailed`] on a failed decrypt.
pub fn run_gcm_command(decrypt: bool, args: &GcmArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    let ((out, out_file), nonce_out, tag_out) = reserve_aead_outputs(
        decrypt,
        [&args.key_path, &args.nonce_path, &args.tag_path],
        &args.in_path,
        &args.out_path,
        args.force,
    )?;
    let nonce = if decrypt {
        read_exact_file(&args.nonce_path, LengthOf::Nonce, args.variant.block_len())?
    } else {
        let mut generated = vec![0u8; args.variant.block_len()];
        dstu_core::randombytes::randombytes_buf(&mut generated)
            .map_err(|e| CliError::Random(e.to_string()))?;
        generated
    };
    let aad = match &args.aad_path {
        Some(path) => std::fs::read(path).map_err(|e| CliError::Io {
            path: path.clone(),
            message: e.to_string(),
        })?,
        None => Vec::new(),
    };
    let input = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;

    let iterations = args.iterations.max(1);
    macro_rules! run_gcm_variant {
        ($cipher:ty, $key_len:literal, $block_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let mut nonce_arr = [0u8; $block_len];
            nonce_arr.copy_from_slice(&nonce);
            let cipher = <$cipher>::new(&key_arr);

            let tag_in = if decrypt {
                Some(read_exact_file(&args.tag_path, LengthOf::Tag, $block_len)?)
            } else {
                None
            };

            let start = std::time::Instant::now();
            let mut buf = vec![0u8; input.len()];
            let mut tag_out = [0u8; $block_len];
            for _ in 0..iterations {
                if decrypt {
                    cipher.decrypt(&nonce_arr, &aad, &input, tag_in.as_ref().unwrap(), &mut buf)?;
                } else {
                    tag_out = cipher.encrypt(&nonce_arr, &aad, &input, &mut buf)?;
                }
            }
            let elapsed = start.elapsed();
            let tag = if decrypt {
                None
            } else {
                Some(tag_out.to_vec())
            };
            (buf, tag, elapsed)
        }};
    }

    let (output, tag, elapsed) = match args.variant {
        KalynaVariant::K128_128 => run_gcm_variant!(Kalyna128_128Gcm, 16, 16),
        KalynaVariant::K128_256 => run_gcm_variant!(Kalyna128_256Gcm, 32, 16),
        KalynaVariant::K256_256 => run_gcm_variant!(Kalyna256_256Gcm, 32, 32),
        KalynaVariant::K256_512 => run_gcm_variant!(Kalyna256_512Gcm, 64, 32),
        KalynaVariant::K512_512 => run_gcm_variant!(Kalyna512_512Gcm, 64, 64),
    };

    out.write_all_and_commit(out_file, &output)?;
    if let (Some(tag), Some((tag_out, tag_file))) = (tag, tag_out) {
        tag_out.write_all_and_commit(tag_file, &tag)?;
    }
    if let Some((nonce_out, nonce_file)) = nonce_out {
        nonce_out.write_all_and_commit(nonce_file, &nonce)?;
    }

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} total_ns={} per_op_ns={}",
            args.iterations,
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct GmacArgs {
    pub variant: KalynaVariant,
    pub key_path: PathBuf,
    pub in_path: PathBuf,
    pub out_path: Option<PathBuf>,
    pub tag_path: Option<PathBuf>,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-gmac compute`/`verify`'s flags: `--variant`/`--key`/`--in` required, plus
/// `--out` (compute) or `--tag` (verify) - [`run_gmac_command`] decides which. **No
/// `--nonce`**: unlike [`kalyna_gmac`](dstu_core::hazmat::kalyna_gmac), GCM's other MAC-only
/// sibling, `hazmat::kalyna_gmac::mac`/`verify` take no IV at all (confirmed by reading the
/// module, not assumed from GCM's shape) - so there is nothing here for a `--nonce` flag to pass.
///
/// # Errors
///
/// [`CliError::MissingFlag`]/[`CliError::UnknownVariant`]/[`CliError::InvalidIterations`]/
/// [`CliError::UnknownFlag`], same cases as [`parse_block_args`].
pub fn parse_gmac_args(args: &[String]) -> Result<GmacArgs, CliError> {
    let scanner = ArgScanner::scan(args, GMAC_FLAGS.values, GMAC_FLAGS.bools)?;
    Ok(GmacArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path_opt("--out")?,
        tag_path: scanner.path_opt("--tag")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Runs `kalyna-gmac compute`/`verify` - `hazmat::kalyna_gmac`, benchmark-scoped
/// (`docs/DECISIONS.md` D-31/D-71). Tag length is the variant's full block length (no `--tag-len`
/// knob, same choice as [`run_gcm_command`]).
///
/// # Errors
///
/// [`CliError::Io`]/[`CliError::WrongLength`] for file problems, [`CliError::MissingFlag`] if
/// `compute` is missing `--out` or `verify` is missing `--tag`, or [`CliError::GmacVerifyFailed`]
/// on a failed `verify`.
pub fn run_gmac_command(verify: bool, args: &GmacArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    let tag_out = if verify {
        None
    } else {
        let out_path = args.out_path.as_ref().ok_or(CliError::MissingFlag("out"))?;
        check_outputs(&[("--out", out_path)], &[("--key", &args.key_path)])?;
        Some(OutputFile::create(
            out_path,
            Some(&args.in_path),
            args.force,
        )?)
    };
    let message = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;
    let tag_in = if verify {
        Some(
            std::fs::read(args.tag_path.as_ref().ok_or(CliError::MissingFlag("tag"))?).map_err(
                |e| CliError::Io {
                    path: args.tag_path.clone().unwrap_or_default(),
                    message: e.to_string(),
                },
            )?,
        )
    } else {
        None
    };

    let iterations = args.iterations.max(1);
    // `_with_cipher` (`docs/DECISIONS.md` D-76 / `docs/TASKS.md` T-127) - same cached-schedule convention as
    // `kalyna-block`/`kalyna-gcm`/`kalyna-xts`.
    macro_rules! run_gmac_variant {
        ($mac:ty, $expanded:ty, $key_len:literal, $block_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let cipher = <$expanded>::new(&key_arr);

            let start = std::time::Instant::now();
            let mut tag = [0u8; $block_len];
            for _ in 0..iterations {
                if verify {
                    <$mac>::verify_with_cipher(&cipher, &message, tag_in.as_ref().unwrap())?;
                } else {
                    tag = <$mac>::mac_with_cipher(&cipher, &message)?;
                }
            }
            (tag.to_vec(), start.elapsed())
        }};
    }

    let (tag, elapsed) = match args.variant {
        KalynaVariant::K128_128 => {
            run_gmac_variant!(Kalyna128_128Gmac, Kalyna128_128ExpandedKey, 16, 16)
        }
        KalynaVariant::K128_256 => {
            run_gmac_variant!(Kalyna128_256Gmac, Kalyna128_256ExpandedKey, 32, 16)
        }
        KalynaVariant::K256_256 => {
            run_gmac_variant!(Kalyna256_256Gmac, Kalyna256_256ExpandedKey, 32, 32)
        }
        KalynaVariant::K256_512 => {
            run_gmac_variant!(Kalyna256_512Gmac, Kalyna256_512ExpandedKey, 64, 32)
        }
        KalynaVariant::K512_512 => {
            run_gmac_variant!(Kalyna512_512Gmac, Kalyna512_512ExpandedKey, 64, 64)
        }
    };

    if let Some((tag_out, tag_file)) = tag_out {
        tag_out.write_all_and_commit(tag_file, &tag)?;
    }

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} total_ns={} per_op_ns={}",
            args.iterations,
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct KwArgs {
    pub variant: KalynaVariant,
    pub key_path: PathBuf,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-kw wrap`/`unwrap`'s flags: `--variant`/`--key`/`--in`/`--out` required,
/// `--iterations` optional - same shape as [`parse_block_args`] minus `--raw-schedule` (KW has no
/// cached-vs-raw distinction to expose, same reason [`kupyna-digest`](parse_digest_args) doesn't).
///
/// # Errors
///
/// Same cases as [`parse_block_args`].
pub fn parse_kw_args(args: &[String]) -> Result<KwArgs, CliError> {
    let scanner = ArgScanner::scan(args, KW_FLAGS.values, KW_FLAGS.bools)?;
    Ok(KwArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Runs `kalyna-kw wrap` (`unwrap = false`, `--in` is the key material to wrap) or
/// `kalyna-kw unwrap` (`unwrap = true`, `--in` is a wrapped blob) - `hazmat::kalyna_kw`,
/// benchmark-scoped (`docs/DECISIONS.md` D-31/D-71). `--in` must be block-aligned (1..=20 blocks for
/// `wrap`, 2..=21 blocks for `unwrap` - see `hazmat::kalyna_kw`'s `MAX_R` bound).
///
/// # Errors
///
/// [`CliError::Io`]/[`CliError::WrongLength`] for file problems, [`CliError::KwInvalidLength`] if
/// `--in` isn't block-aligned or within `MAX_R`, or [`CliError::KwChecksumMismatch`] if `unwrap`'s
/// trailing checksum block doesn't verify.
pub fn run_kw_command(unwrap: bool, args: &KwArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    check_outputs(&[("--out", &args.out_path)], &[("--key", &args.key_path)])?;
    let (out, out_file) = OutputFile::create(&args.out_path, Some(&args.in_path), args.force)?;
    let input = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;

    let iterations = args.iterations.max(1);
    // `_with_cipher` (`docs/DECISIONS.md` D-76 / `docs/TASKS.md` T-127) - same cached-schedule convention as
    // `run_gmac_command` above; this is the one benchmark T-127 identified where
    // the redone-every-call schedule cost isn't amortized by message size (KW's input is at most
    // `MAX_R` blocks), so this fix has the most direct effect on KW's own reported numbers.
    macro_rules! run_kw_variant {
        ($kw:ty, $expanded:ty, $key_len:literal, $block_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let cipher = <$expanded>::new(&key_arr);

            let out_len = if unwrap {
                input
                    .len()
                    .checked_sub($block_len)
                    .ok_or(CliError::KwInvalidLength)?
            } else {
                input.len() + $block_len
            };
            let mut out = vec![0u8; out_len];

            let start = std::time::Instant::now();
            for _ in 0..iterations {
                if unwrap {
                    <$kw>::unwrap_with_cipher(&cipher, &input, &mut out).map_err(|e| match e {
                        dstu_core::hazmat::kalyna_kw::KwError::InvalidLength => {
                            CliError::KwInvalidLength
                        }
                        dstu_core::hazmat::kalyna_kw::KwError::ChecksumMismatch => {
                            CliError::KwChecksumMismatch
                        }
                    })?;
                } else {
                    <$kw>::wrap_with_cipher(&cipher, &input, &mut out)
                        .map_err(|_| CliError::KwInvalidLength)?;
                }
            }
            (out, start.elapsed())
        }};
    }

    let (output, elapsed) = match args.variant {
        KalynaVariant::K128_128 => {
            run_kw_variant!(Kalyna128_128Kw, Kalyna128_128ExpandedKey, 16, 16)
        }
        KalynaVariant::K128_256 => {
            run_kw_variant!(Kalyna128_256Kw, Kalyna128_256ExpandedKey, 32, 16)
        }
        KalynaVariant::K256_256 => {
            run_kw_variant!(Kalyna256_256Kw, Kalyna256_256ExpandedKey, 32, 32)
        }
        KalynaVariant::K256_512 => {
            run_kw_variant!(Kalyna256_512Kw, Kalyna256_512ExpandedKey, 64, 32)
        }
        KalynaVariant::K512_512 => {
            run_kw_variant!(Kalyna512_512Kw, Kalyna512_512ExpandedKey, 64, 64)
        }
    };

    out.write_all_and_commit(out_file, &output)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} total_ns={} per_op_ns={}",
            args.iterations,
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct XtsArgs {
    pub variant: KalynaVariant,
    pub key_path: PathBuf,
    /// One block's worth of bytes - the "data unit" tweak seed (`hazmat::kalyna_xts`'s `iv`
    /// parameter), not a sector index this CLI derives on the caller's behalf.
    pub tweak_path: PathBuf,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kalyna-xts encrypt`/`decrypt`'s flags: `--variant`/`--key`/`--tweak`/`--in`/`--out`
/// required, `--iterations` optional.
///
/// # Errors
///
/// Same cases as [`parse_block_args`], plus `--tweak` sharing `--key`'s missing-flag handling.
pub fn parse_xts_args(args: &[String]) -> Result<XtsArgs, CliError> {
    let scanner = ArgScanner::scan(args, XTS_FLAGS.values, XTS_FLAGS.bools)?;
    Ok(XtsArgs {
        variant: scanner.variant(KalynaVariant::parse)?,
        key_path: scanner.path("--key")?,
        tweak_path: scanner.path("--tweak")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Runs `kalyna-xts encrypt`/`decrypt` - `hazmat::kalyna_xts`, benchmark-scoped
/// (`docs/DECISIONS.md` D-31/D-71). Confidentiality-only, no tag - see the module doc comment for why
/// that's the correct design for this mode, not a gap. `--in` must be at least one block long.
///
/// # Errors
///
/// [`CliError::Io`]/[`CliError::WrongLength`] for file problems, or
/// [`CliError::XtsInvalidLength`] if `--in` is shorter than one block.
pub fn run_xts_command(decrypt: bool, args: &XtsArgs) -> Result<(), CliError> {
    let key = read_exact_file(&args.key_path, LengthOf::Key, args.variant.key_len())?;
    let tweak = read_exact_file(&args.tweak_path, LengthOf::Tweak, args.variant.block_len())?;
    check_outputs(
        &[("--out", &args.out_path)],
        &[("--key", &args.key_path), ("--tweak", &args.tweak_path)],
    )?;
    let (out, out_file) = OutputFile::create(&args.out_path, Some(&args.in_path), args.force)?;
    let input = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;

    let iterations = args.iterations.max(1);
    macro_rules! run_xts_variant {
        ($xts:ty, $key_len:literal, $block_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let mut tweak_arr = [0u8; $block_len];
            tweak_arr.copy_from_slice(&tweak);
            let cipher = <$xts>::new(&key_arr);

            let start = std::time::Instant::now();
            let mut buf = input.clone();
            for _ in 0..iterations {
                buf = input.clone();
                if decrypt {
                    cipher
                        .decrypt_in_place(&tweak_arr, &mut buf)
                        .map_err(|_| CliError::XtsInvalidLength)?;
                } else {
                    cipher
                        .encrypt_in_place(&tweak_arr, &mut buf)
                        .map_err(|_| CliError::XtsInvalidLength)?;
                }
            }
            (buf, start.elapsed())
        }};
    }

    let (output, elapsed) = match args.variant {
        KalynaVariant::K128_128 => run_xts_variant!(Kalyna128_128Xts, 16, 16),
        KalynaVariant::K128_256 => run_xts_variant!(Kalyna128_256Xts, 32, 16),
        KalynaVariant::K256_256 => run_xts_variant!(Kalyna256_256Xts, 32, 32),
        KalynaVariant::K256_512 => run_xts_variant!(Kalyna256_512Xts, 64, 32),
        KalynaVariant::K512_512 => run_xts_variant!(Kalyna512_512Xts, 64, 64),
    };

    out.write_all_and_commit(out_file, &output)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        eprintln!(
            "iterations={} total_ns={} per_op_ns={}",
            args.iterations,
            elapsed.as_nanos(),
            per_op_ns
        );
    }

    Ok(())
}

const SECRETSTREAM_KEY_LEN: usize = 32;
#[cfg(test)]
const SECRETSTREAM_HEADER_LEN: usize = 32;
#[cfg(test)]
const SECRETSTREAM_TAG_LEN: usize = 16;

/// Plaintext bytes per record in the `encrypt` file format (D-208), owned by the core codec
/// (T-284). It also bounds peak memory on both sides, independent of `--in`'s size (D-42).
const SECRETSTREAM_CHUNK_BYTES: usize = dstu_core::crypto_secretstream::CHUNK_BYTES;

/// Buffer size for `encrypt`/`decrypt` file I/O (T-286), matching the stdout writer.
const IO_BUFFER_BYTES: usize = 64 * 1024;

/// What `encrypt`/`decrypt` derive the stream key from (T-262, `docs/DECISIONS.md` D-219).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// `--key`: a `keygen` key file.
    Key(PathBuf),
    /// `--passphrase-file`.
    PassphraseFile(PathBuf),
    /// Asked on the terminal: `encrypt --passphrase`, or `decrypt` with neither flag.
    PassphraseTerminal,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SecretstreamArgs {
    pub credential: Credential,
    pub in_path: Source,
    pub out_path: Sink,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `encrypt`'s flags: exactly one of `--key`/`--passphrase`/`--passphrase-file`, plus
/// `--in`/`--out`. No `--nonce`/`--tag`/`--aad`/`--variant` - `dstu_core::crypto_secretstream`
/// (D-68) already removed every one of those knobs, and the Argon2 cost is fixed too (D-219).
///
/// # Errors
///
/// [`CliError::MissingOneOf`], [`CliError::ExclusiveFlags`], [`CliError::MissingFlag`],
/// [`CliError::UnknownFlag`] and the other [`ArgScanner`] errors.
pub fn parse_encrypt_args(args: &[String]) -> Result<SecretstreamArgs, CliError> {
    let scanner = ArgScanner::scan(args, ENCRYPT_FLAGS.values, ENCRYPT_FLAGS.bools)?;
    let credential = match (
        scanner.path_opt("--key")?,
        scanner.bool_flag("--passphrase"),
        scanner.path_opt("--passphrase-file")?,
    ) {
        (Some(key), false, None) => Credential::Key(key),
        (None, true, None) => Credential::PassphraseTerminal,
        (None, false, Some(file)) => Credential::PassphraseFile(file),
        (None, false, None) => return Err(CliError::MissingOneOf("key", "passphrase")),
        (Some(_), true, _) => return Err(CliError::ExclusiveFlags("key", "passphrase")),
        (Some(_), false, Some(_)) => {
            return Err(CliError::ExclusiveFlags("key", "passphrase-file"))
        }
        (None, true, Some(_)) => {
            return Err(CliError::ExclusiveFlags("passphrase", "passphrase-file"))
        }
    };
    secretstream_args(&scanner, credential)
}

/// Parses `decrypt`'s flags: `--key` or `--passphrase-file` or neither (the terminal is asked if
/// `--in` turns out to be a passphrase file), plus `--in`/`--out`.
///
/// # Errors
///
/// [`CliError::PassphraseFlagOnDecrypt`], [`CliError::ExclusiveFlags`] and the other
/// [`ArgScanner`] errors.
pub fn parse_decrypt_args(args: &[String]) -> Result<SecretstreamArgs, CliError> {
    let scanner = ArgScanner::scan(args, DECRYPT_FLAGS.values, DECRYPT_FLAGS.bools)?;
    if scanner.bool_flag("--passphrase") {
        return Err(CliError::PassphraseFlagOnDecrypt);
    }
    let credential = match (
        scanner.path_opt("--key")?,
        scanner.path_opt("--passphrase-file")?,
    ) {
        (Some(key), None) => Credential::Key(key),
        (None, Some(file)) => Credential::PassphraseFile(file),
        (None, None) => Credential::PassphraseTerminal,
        (Some(_), Some(_)) => return Err(CliError::ExclusiveFlags("key", "passphrase-file")),
    };
    secretstream_args(&scanner, credential)
}

fn secretstream_args(
    scanner: &ArgScanner,
    credential: Credential,
) -> Result<SecretstreamArgs, CliError> {
    let in_path = scanner.input("--in")?;
    let (out_path, force) = scanner.output_and_force()?;
    Ok(SecretstreamArgs {
        credential,
        in_path,
        out_path,
        force,
    })
}

/// A fresh temp path next to `out_path` (same directory, so the final `std::fs::rename` stays on
/// one filesystem), with a random suffix from the OS CSPRNG. A fixed suffix let anyone who can
/// write to that directory plant a symlink there in advance (T-241). The suffix is appended to the
/// `OsString`, not built with `Path::with_extension` (which would replace an existing extension) or
/// `format!` (lossy on non-UTF-8 paths).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails.
fn temp_path_beside(out_path: &std::path::Path) -> Result<PathBuf, CliError> {
    let mut suffix = [0u8; 8];
    dstu_core::randombytes::randombytes_buf(&mut suffix)
        .map_err(|e| CliError::Random(e.to_string()))?;
    let mut name = out_path.as_os_str().to_os_string();
    name.push(".uacrypt-tmp-");
    for byte in suffix {
        name.push(format!("{byte:02x}"));
    }
    Ok(PathBuf::from(name))
}

/// Opens `path` for writing only if nothing exists there yet, whether a file or a symlink:
/// `create_new` is `O_CREAT | O_EXCL`, which never follows a link. On Unix the file gets mode
/// `0600`, so a key, a temp file or a decrypted plaintext is never readable by other users. On
/// Windows it gets a protected DACL for the current user only, set at creation (T-300, D-250;
/// before that it inherited its directory's ACL, T-241).
fn create_private_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        private_file::create_new(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
}

/// Refuses an existing regular file at an output path that starts like a typed key file, or that
/// cannot be read to find out (T-268, R2, `docs/DECISIONS.md` D-216): `--force` never destroys a
/// key. Reads only [`keyfile::SNIFF_LEN`] bytes, never key hex. A symlink is not followed: the
/// rename replaces the link itself. A safety net, not a boundary - raw keys are not recognised, and
/// the file can change between this check and the rename.
///
/// # Errors
///
/// [`CliError::OutputIsKeyFile`] or [`CliError::OutputUncheckable`].
fn refuse_key_file(path: &std::path::Path) -> Result<(), CliError> {
    use std::io::Read;

    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Ok(());
    }
    let mut head = Vec::with_capacity(keyfile::SNIFF_LEN);
    std::fs::File::open(path)
        .and_then(|file| file.take(keyfile::SNIFF_LEN as u64).read_to_end(&mut head))
        .map_err(|e| CliError::OutputUncheckable {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    match keyfile::sniff_kind(&head) {
        Some(kind) => Err(CliError::OutputIsKeyFile {
            path: path.to_path_buf(),
            kind,
        }),
        None => Ok(()),
    }
}

/// One non-key output file (`docs/TASKS.md` T-258, rule R2, `docs/DECISIONS.md` D-214). The
/// result is written to a private temp file beside `path` and only renamed onto it by
/// [`OutputFile::commit`], so a failed command never leaves partial output. Without `--force`,
/// [`OutputFile::create`] first reserves `path` as an empty placeholder with `create_new`, which
/// refuses an existing file or symlink atomically and before any work is done; std has no
/// rename that refuses to replace, and a hard-link publish fails on FAT/exFAT. With `--force` there
/// is no placeholder and the rename replaces the old file (or a symlink itself, never its target).
/// Dropped without a commit, it removes the temp file and the placeholder.
struct OutputFile {
    path: PathBuf,
    tmp_path: Option<PathBuf>,
    placeholder: bool,
    committed: bool,
    /// T-301: the placeholder and the temp file are removed on Ctrl-C too, which skips `Drop`.
    placeholder_guard: Option<cleanup::Guard>,
    tmp_guard: Option<cleanup::Guard>,
}

impl OutputFile {
    /// Reserves `path` (unless `force`) and opens the temp file the output is written to.
    /// `input` (none for stdin) only shapes the error message when `path` already exists.
    ///
    /// # Errors
    ///
    /// [`CliError::OutputExists`] if `path` exists and `force` is off, [`CliError::Random`] if the
    /// temp name cannot be drawn, or [`CliError::Io`].
    fn create(
        path: &std::path::Path,
        input: Option<&std::path::Path>,
        force: bool,
    ) -> Result<(Self, std::fs::File), CliError> {
        let io_err = |p: &std::path::Path, e: std::io::Error| CliError::Io {
            path: p.to_path_buf(),
            message: e.to_string(),
        };
        let mut output = Self {
            path: path.to_path_buf(),
            tmp_path: None,
            placeholder: false,
            committed: false,
            placeholder_guard: None,
            tmp_guard: None,
        };
        if force {
            refuse_key_file(path)?;
        } else {
            match create_private_new(path) {
                Ok(_) => {
                    output.placeholder = true;
                    output.placeholder_guard = cleanup::register(path);
                }
                // Windows reports a directory as access denied, not as already existing.
                Err(_) if path.is_dir() => {
                    return Err(io_err(path, std::io::Error::other("is a directory")));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    refuse_key_file(path)?;
                    return Err(CliError::OutputExists {
                        path: path.to_path_buf(),
                        same_as_input: input.is_some_and(|input| same_file(path, input)),
                    });
                }
                Err(e) => return Err(io_err(path, e)),
            }
        }
        let tmp_path = temp_path_beside(path)?;
        let file = create_private_new(&tmp_path).map_err(|e| io_err(&tmp_path, e))?;
        output.tmp_guard = cleanup::register(&tmp_path);
        output.tmp_path = Some(tmp_path);
        Ok((output, file))
    }

    /// The temp path, for error messages about writes to the file [`OutputFile::create`] returned.
    fn tmp_path(&self) -> &std::path::Path {
        self.tmp_path.as_deref().unwrap_or(&self.path)
    }

    /// Flushes `file` to disk, closes it (Windows cannot rename an open file) and renames it onto
    /// the output path.
    ///
    /// # Errors
    ///
    /// [`CliError::Io`]; the temp file and placeholder are then removed on drop.
    fn commit(mut self, file: std::fs::File) -> Result<(), CliError> {
        file.sync_all().map_err(|e| CliError::Io {
            path: self.tmp_path().to_path_buf(),
            message: e.to_string(),
        })?;
        drop(file);
        // Out of the interruption table before the rename puts the output at `self.path`, and
        // both with the cleanup held off, so a Ctrl-C can neither delete the finished output nor
        // leave the placeholder behind.
        cleanup::hold_off(|| {
            self.placeholder_guard = None;
            match &self.tmp_path {
                Some(tmp_path) => std::fs::rename(tmp_path, &self.path),
                None => Ok(()),
            }
        })
        .map_err(|e| CliError::Io {
            path: self.path.clone(),
            message: e.to_string(),
        })?;
        self.committed = true;
        Ok(())
    }

    /// Writes `bytes` to `file` and commits it - the whole-buffer commands' single write.
    ///
    /// # Errors
    ///
    /// [`CliError::Io`].
    fn write_all_and_commit(self, mut file: std::fs::File, bytes: &[u8]) -> Result<(), CliError> {
        use std::io::Write;
        file.write_all(bytes).map_err(|e| CliError::Io {
            path: self.tmp_path().to_path_buf(),
            message: e.to_string(),
        })?;
        self.commit(file)
    }
}

impl Drop for OutputFile {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(tmp_path) = &self.tmp_path {
            let _ = std::fs::remove_file(tmp_path);
        }
        if self.placeholder {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Where a command reads `--in` from: a file, or stdin for `--in -` (T-260, `docs/DECISIONS.md`
/// D-217). Only [`ArgScanner::input`] makes a [`Source::Stdin`], so a `-` inside a `hash --check`
/// list stays a file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Stdin,
    File(PathBuf),
}

impl Source {
    /// The name used in error messages.
    fn label(&self) -> PathBuf {
        match self {
            Source::Stdin => PathBuf::from("<stdin>"),
            Source::File(path) => path.clone(),
        }
    }

    fn path(&self) -> Option<&std::path::Path> {
        match self {
            Source::Stdin => None,
            Source::File(path) => Some(path),
        }
    }

    fn io_error(&self, e: &std::io::Error) -> CliError {
        CliError::Io {
            path: self.label(),
            message: e.to_string(),
        }
    }

    /// Opens the input, with a progress line on stderr for a long read (T-261, D-218); nothing is
    /// read yet. The line is gone once the reader is dropped.
    fn open(&self) -> Result<Box<dyn std::io::Read>, CliError> {
        let (reader, total) = self.open_sized()?;
        Ok(progress::wrap(reader, total))
    }

    /// Opens the input and returns its size when known, for a caller that starts the progress line
    /// itself later (`decrypt`, after a passphrase prompt).
    fn open_sized(&self) -> Result<(Box<dyn std::io::Read>, Option<u64>), CliError> {
        match self {
            Source::Stdin => Ok((Box::new(std::io::stdin().lock()), None)),
            Source::File(path) => {
                let file = std::fs::File::open(path).map_err(|e| self.io_error(&e))?;
                // A FIFO or device reports no useful length: counted like stdin.
                let total = file
                    .metadata()
                    .ok()
                    .filter(std::fs::Metadata::is_file)
                    .map(|m| m.len());
                Ok((
                    Box::new(std::io::BufReader::with_capacity(IO_BUFFER_BYTES, file)),
                    total,
                ))
            }
        }
    }

    /// Opens the input without a progress line.
    fn open_plain(&self) -> Result<Box<dyn std::io::Read>, CliError> {
        match self {
            Source::Stdin => Ok(Box::new(std::io::stdin().lock())),
            Source::File(path) => std::fs::File::open(path)
                .map(|file| Box::new(file) as Box<dyn std::io::Read>)
                .map_err(|e| self.io_error(&e)),
        }
    }

    /// Reads the whole input - only for the `box-seal`/`box-open` `--iterations` benchmark paths
    /// (T-265). No progress line: it would reach 100% and then sit through the in-memory seal
    /// (D-218).
    fn read_all(&self) -> Result<Vec<u8>, CliError> {
        use std::io::Read;
        let mut bytes = Vec::new();
        self.open_plain()?
            .read_to_end(&mut bytes)
            .map_err(|e| self.io_error(&e))?;
        Ok(bytes)
    }
}

/// Where a command writes `--out`: a file (through [`OutputFile`]), or stdout for `--out -`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    Stdout,
    File(PathBuf),
}

impl Sink {
    /// Runs [`check_outputs`] for a file output; stdout names no file.
    fn check_against(&self, keys: &[(&'static str, &std::path::Path)]) -> Result<(), CliError> {
        match self {
            Sink::Stdout => Ok(()),
            Sink::File(path) => check_outputs(&[("--out", path)], keys),
        }
    }

    /// The refusals of [`Output::create`], checked without creating anything, for a command that
    /// asks for a passphrase before reserving its output (D-219): nobody types a passphrase only
    /// to hear that `--out` exists. `Output::create` still decides for real afterwards.
    ///
    /// # Errors
    ///
    /// [`CliError::BinaryToTerminal`], [`CliError::OutputExists`], [`CliError::OutputIsKeyFile`],
    /// [`CliError::OutputUncheckable`] or [`CliError::Io`] for a directory.
    fn precheck(&self, input: &Source, force: bool) -> Result<(), CliError> {
        use std::io::IsTerminal;
        let path = match self {
            Sink::Stdout => return refuse_binary_to_terminal(std::io::stdout().is_terminal()),
            Sink::File(path) => path,
        };
        if force {
            return refuse_key_file(path);
        }
        if std::fs::symlink_metadata(path).is_err() {
            return Ok(());
        }
        if path.is_dir() {
            return Err(CliError::Io {
                path: path.clone(),
                message: "is a directory".to_string(),
            });
        }
        refuse_key_file(path)?;
        Err(CliError::OutputExists {
            path: path.clone(),
            same_as_input: input.path().is_some_and(|input| same_file(path, input)),
        })
    }
}

/// Refuses binary output to a terminal: it would garble the screen and cannot be copied back
/// (S1 (a), D-217). A separate function so the decision is testable without a terminal.
fn refuse_binary_to_terminal(stdout_is_terminal: bool) -> Result<(), CliError> {
    if stdout_is_terminal {
        return Err(CliError::BinaryToTerminal);
    }
    Ok(())
}

/// The binary output of `encrypt`/`decrypt`/`sign`/`box-seal`/`box-open`: an [`OutputFile`]
/// (temp file, renamed on commit) or stdout. Stdout cannot be taken back, so [`Output::finish`]
/// marks an error after the first byte as [`CliError::StdoutIncomplete`]; `decrypt` writes only
/// chunks whose tag verified, so what was printed is authentic but not the whole message.
enum Output {
    File(OutputFile, std::io::BufWriter<std::fs::File>),
    Stdout {
        writer: std::io::BufWriter<std::io::StdoutLock<'static>>,
        written: bool,
    },
}

impl Output {
    /// Call after the key files are read and before `--in` is read (D-214's order), so a refused
    /// output costs no work and a terminal never waits for typed input.
    ///
    /// # Errors
    ///
    /// [`CliError::BinaryToTerminal`], or whatever [`OutputFile::create`] returns.
    fn create(sink: &Sink, input: &Source, force: bool) -> Result<Self, CliError> {
        use std::io::IsTerminal;
        match sink {
            Sink::Stdout => {
                let stdout = std::io::stdout();
                refuse_binary_to_terminal(stdout.is_terminal())?;
                Ok(Output::Stdout {
                    writer: std::io::BufWriter::with_capacity(64 * 1024, stdout.lock()),
                    written: false,
                })
            }
            Sink::File(path) => {
                let (output, file) = OutputFile::create(path, input.path(), force)?;
                Ok(Output::File(
                    output,
                    std::io::BufWriter::with_capacity(IO_BUFFER_BYTES, file),
                ))
            }
        }
    }
}

/// A write that reports failures as [`CliError`], naming what failed. [`Output`] is the real one;
/// unit tests write to a `Vec`.
trait WriteOutput {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), CliError>;
}

impl WriteOutput for Output {
    /// Writes `bytes`, naming the temp file or `<stdout>` on failure.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        use std::io::Write;
        match self {
            Output::File(output, file) => file.write_all(bytes).map_err(|e| CliError::Io {
                path: output.tmp_path().to_path_buf(),
                message: e.to_string(),
            }),
            Output::Stdout { writer, written } => {
                *written |= !bytes.is_empty();
                writer.write_all(bytes).map_err(|e| stdout_error(&e))
            }
        }
    }
}

impl Output {
    /// Commits the output if `result` is `Ok`; otherwise drops it (a file output leaves nothing
    /// behind). A failure once stdout has output becomes [`CliError::StdoutIncomplete`].
    ///
    /// # Errors
    ///
    /// `result`'s error, or a commit/flush [`CliError::Io`].
    fn finish(self, result: Result<(), CliError>) -> Result<(), CliError> {
        use std::io::Write;
        match self {
            Output::File(output, writer) => result.and_then(|()| {
                let file = writer.into_inner().map_err(|e| CliError::Io {
                    path: output.tmp_path().to_path_buf(),
                    message: e.error().to_string(),
                })?;
                output.commit(file)
            }),
            Output::Stdout {
                mut writer,
                written,
            } => {
                let result = result.and_then(|()| writer.flush().map_err(|e| stdout_error(&e)));
                match result {
                    Err(e) if written => Err(CliError::StdoutIncomplete(Box::new(e))),
                    other => other,
                }
            }
        }
    }
}

/// Writes a key line to a new file ([`write_new_key_file`]) or, for a public key, to stdout.
fn write_key_output(sink: &Sink, line: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    match sink {
        Sink::File(path) => write_new_key_file(path, line),
        Sink::Stdout => {
            let mut out = std::io::stdout().lock();
            out.write_all(line)
                .and_then(|()| out.flush())
                .map_err(|e| stdout_error(&e))
        }
    }
}

/// Whether `a` and `b` resolve to the same existing path (symlinks followed). Only used to word
/// [`CliError::OutputExists`]; a hard link to `--in` is still refused, just without the hint.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    matches!(
        (std::fs::canonicalize(a), std::fs::canonicalize(b)),
        (Ok(x), Ok(y)) if x == y
    )
}

/// One reserved output and the temp file it is written to.
type ReservedOutput = (OutputFile, std::fs::File);

/// The outputs of `kalyna-ccm`/`kalyna-gcm` (T-258, D-214): `--out` always, plus `--nonce` and
/// `--tag` on encrypt, all reserved up front so a failure releases every one. On decrypt `--nonce`
/// and `--tag` are inputs, protected like `--key` from being named as `--out`.
///
/// # Errors
///
/// [`CliError::SameOutputPath`], or whatever [`OutputFile::create`] returns.
fn reserve_aead_outputs(
    decrypt: bool,
    [key, nonce, tag]: [&std::path::Path; 3],
    input: &std::path::Path,
    out: &std::path::Path,
    force: bool,
) -> Result<
    (
        ReservedOutput,
        Option<ReservedOutput>,
        Option<ReservedOutput>,
    ),
    CliError,
> {
    if decrypt {
        check_outputs(
            &[("--out", out)],
            &[("--key", key), ("--nonce", nonce), ("--tag", tag)],
        )?;
        return Ok((OutputFile::create(out, Some(input), force)?, None, None));
    }
    check_outputs(
        &[("--nonce", nonce), ("--out", out), ("--tag", tag)],
        &[("--key", key)],
    )?;
    let out = OutputFile::create(out, Some(input), force)?;
    let nonce = OutputFile::create(nonce, Some(input), force)?;
    let tag = OutputFile::create(tag, Some(input), force)?;
    Ok((out, Some(nonce), Some(tag)))
}

/// Refuses an output that names the same file as another output or as one of the command's key
/// inputs (T-258, D-214): `decrypt --key k --out k --force` would otherwise replace the only key
/// for the file with its plaintext, and two outputs would silently replace each other. A usage
/// error with or without `--force`; without it the "pass --force" hint would be wrong. Paths are
/// compared as absolute paths and, when both exist, after resolving symlinks.
///
/// # Errors
///
/// [`CliError::SameOutputPath`] for the first such pair.
fn check_outputs(
    outputs: &[(&'static str, &std::path::Path)],
    keys: &[(&'static str, &std::path::Path)],
) -> Result<(), CliError> {
    let absolute = |p: &std::path::Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    for (i, (flag, path)) in outputs.iter().enumerate() {
        for (other, other_path) in outputs[i + 1..].iter().chain(keys) {
            if absolute(path) == absolute(other_path) || same_file(path, other_path) {
                return Err(CliError::SameOutputPath(flag, other));
            }
        }
    }
    Ok(())
}

/// Writes a key file (secret or public) to `path` via [`create_private_new`]. It refuses to
/// replace anything already there, because a keygen run over an existing key file would destroy
/// that key and everything encrypted to it (T-241, owner decision 2026-09-23); a public key gets
/// the same refusal, with no `--force`, since `box-pubkey --key k --out k` would otherwise destroy
/// the secret key it was derived from (T-258, D-214). A failed write removes the partial file.
///
/// # Errors
///
/// Returns [`CliError::KeyFileExists`] if `path` exists (including as a symlink), or
/// [`CliError::Io`] for any other open/write/sync failure.
fn write_new_key_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    let io_err = |e: std::io::Error| CliError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };
    let mut file = create_private_new(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::KeyFileExists(path.to_path_buf())
        } else {
            io_err(e)
        }
    })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(io_err(e));
    }
    Ok(())
}

fn read_exact_or_truncated(
    input: &mut impl std::io::Read,
    buf: &mut [u8],
    source: &Source,
) -> Result<(), CliError> {
    match input.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(CliError::SecretstreamTruncated)
        }
        Err(e) => Err(source.io_error(&e)),
    }
}

/// Reads from `reader` until `buf` is full or the input ends, and returns how many bytes it got. A
/// single `read` may legally return fewer bytes than asked for, which would emit a short
/// non-`Final` record that every reader rejects (D-208).
fn fill_chunk(reader: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Writes the `encrypt` file format (D-208) for everything `input` yields: the format version byte,
/// the secretstream header, then one record per [`SECRETSTREAM_CHUNK_BYTES`] of plaintext, using
/// [`dstu_core::crypto_secretstream::PushState`]. One-chunk-ahead buffering (`cur`/`next`) is what
/// lets the last chunk be tagged [`Tag::Final`](dstu_core::crypto_secretstream::Tag::Final)
/// without a second pass over the input - including the empty-input case, which produces a single
/// zero-length `Final` chunk. Test-only since T-269: `encrypt` gets its encryptor and prefix from
/// the key or the passphrase-file codec and calls [`write_stream_records`] itself.
#[cfg(test)]
fn write_secretstream_file(
    key: &dstu_core::crypto_secretstream::Key,
    input: &mut impl std::io::Read,
    source: &Source,
    out: &mut impl WriteOutput,
) -> Result<(), CliError> {
    let (mut enc, prefix) = dstu_core::crypto_secretstream::FileEncryptor::init(key)?;
    out.write_all(&prefix)?;
    write_stream_records(&mut enc, input, source, out)
}

/// Writes one record per [`SECRETSTREAM_CHUNK_BYTES`] of `input` through an encryptor whose prefix
/// is already written - shared by `encrypt` and `box-seal` (T-265).
fn write_stream_records(
    enc: &mut dstu_core::crypto_secretstream::FileEncryptor,
    input: &mut impl std::io::Read,
    source: &Source,
    out: &mut impl WriteOutput,
) -> Result<(), CliError> {
    use dstu_core::crypto_secretstream::{CHUNK_BYTES, MAX_RECORD_BYTES};

    let mut read_chunk = |buf: &mut [u8]| -> Result<usize, CliError> {
        fill_chunk(input, buf).map_err(|e| source.io_error(&e))
    };

    let mut record = vec![0u8; MAX_RECORD_BYTES];
    let mut cur = vec![0u8; CHUNK_BYTES];
    let mut cur_len = read_chunk(&mut cur)?;
    let mut next = vec![0u8; CHUNK_BYTES];
    loop {
        let next_len = read_chunk(&mut next)?;
        if next_len == 0 {
            let n = enc.seal_final(&cur[..cur_len], &mut record)?;
            out.write_all(&record[..n])?;
            return Ok(());
        }
        let (Ok(chunk), Ok(full_record)) = (
            <&[u8; CHUNK_BYTES]>::try_from(&cur[..cur_len]),
            <&mut [u8; MAX_RECORD_BYTES]>::try_from(record.as_mut_slice()),
        ) else {
            unreachable!("fill_chunk returns a short chunk only at the end of the input")
        };
        enc.seal_chunk(chunk, full_record)?;
        out.write_all(&record)?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
}

/// The stream key `encrypt`/`decrypt` use, once `--key` or `--passphrase-file` is read.
enum StreamSecret {
    Key(dstu_core::crypto_secretstream::Key),
    /// `None`: ask on the terminal when the passphrase is needed.
    Passphrase(Option<zeroize::Zeroizing<Vec<u8>>>),
}

/// Writes `encrypt`'s output: for a passphrase, the D-219 header first and the stream under the
/// Argon2id-derived key. `--in` is opened before the terminal is asked, so a missing input costs
/// no typing, and before anything is read, so no progress line is drawn over the prompt. The
/// output is reserved (`create`) only after the key exists: a Ctrl-C at the prompt kills the
/// process without `Drop`, and would otherwise leave the reserved `--out` and its temp file
/// behind (D-219); [`Sink::precheck`] has already refused an output `create` would refuse.
fn run_secretstream_encrypt(
    secret: StreamSecret,
    source: &Source,
    create: impl FnOnce() -> Result<Output, CliError>,
) -> Result<(), CliError> {
    let mut input = source.open()?;
    let (mut enc, prefix) = match secret {
        StreamSecret::Key(key) => {
            let (enc, prefix) = dstu_core::crypto_secretstream::FileEncryptor::init(&key)?;
            (enc, prefix.to_vec())
        }
        StreamSecret::Passphrase(given) => {
            let phrase = match given {
                Some(phrase) => phrase,
                None => passphrase::from_terminal(true)?,
            };
            let (enc, prefix) = dstu_core::crypto_pwhash::passphrase_file::seal_stream(&phrase)
                .map_err(passphrase::cli_error)?;
            (enc, prefix.to_vec())
        }
    };
    let mut out = create()?;
    let result = out
        .write_all(&prefix)
        .and_then(|()| write_stream_records(&mut enc, &mut input, source, &mut out));
    // Closed before the rename: an in-place `--force` must not rename over an open `--in`.
    drop(input);
    out.finish(result)
}

/// Reads `--in`'s first byte to tell a passphrase file (D-219) from a key-encrypted stream, then
/// decrypts it. The header is read from the bare input and the progress line (T-261) starts only
/// after the passphrase is known, so it never draws over the prompt; the output is reserved only
/// then too (see [`run_secretstream_encrypt`]). A failed tag under a passphrase is reported as a
/// wrong passphrase.
fn run_secretstream_decrypt(
    secret: StreamSecret,
    source: &Source,
    create: impl FnOnce() -> Result<Output, CliError>,
) -> Result<(), CliError> {
    use dstu_core::crypto_pwhash::passphrase_file::{Header, CONTAINER_TYPE, HEADER_BYTES};
    use dstu_core::crypto_secretstream::FORMAT_VERSION;

    let (mut raw, total) = source.open_sized()?;
    let mut first = [0u8; 1];
    read_exact_or_truncated(&mut raw, &mut first, source)?;
    let (mut dec, by_passphrase) = match (first[0], secret) {
        (CONTAINER_TYPE, StreamSecret::Key(_)) => {
            // A ZIP starts with the same `P`: "encrypted with a passphrase" would be false.
            let mut next = [0u8; 2];
            return Err(match read_exact_or_truncated(&mut raw, &mut next, source) {
                Ok(()) if next == *b"K\x03" => CliError::PassphraseFormatUnsupported {
                    version: next[0],
                    kdf: next[1],
                },
                Ok(()) | Err(CliError::SecretstreamTruncated) => {
                    CliError::DecryptKeyForPassphraseFile
                }
                Err(e) => return Err(e),
            });
        }
        (CONTAINER_TYPE, StreamSecret::Passphrase(given)) => {
            let mut header = [0u8; HEADER_BYTES];
            header[0] = first[0];
            read_exact_or_truncated(&mut raw, &mut header[1..], source)?;
            let header = Header::parse(&header).map_err(passphrase::cli_error)?;
            let phrase = match given {
                Some(phrase) => phrase,
                None => passphrase::from_terminal(false)?,
            };
            let dec = header.open_stream(&phrase).map_err(passphrase::cli_error)?;
            read_exact_or_truncated(&mut raw, &mut first, source)?;
            (dec, true)
        }
        (FORMAT_VERSION, StreamSecret::Passphrase(_)) => return Err(CliError::DecryptNeedsKey),
        (other, StreamSecret::Passphrase(_)) => {
            return Err(CliError::SecretstreamUnsupportedVersion(other))
        }
        (_, StreamSecret::Key(key)) => (
            dstu_core::crypto_secretstream::FileDecryptor::new(&key),
            false,
        ),
    };
    let mut out = create()?;
    let mut input = progress::wrap(raw, total);
    let fed = dec
        .feed(
            &first,
            &mut [0u8; dstu_core::crypto_secretstream::CHUNK_BYTES],
        )
        .map_err(CliError::from);
    let result = match fed
        .and_then(|_| decrypt_stream_records(&mut dec, &mut input, source, &mut out))
    {
        Err(CliError::SecretstreamVerifyFailed) if by_passphrase => Err(CliError::PassphraseWrong),
        other => other,
    };
    drop(input);
    out.finish(result)
}

/// Decrypts the rest of a stream file (D-208) through `dec`, which already consumed whatever came
/// before `in_file`'s position (`decrypt`: the version byte; `box-open`: the box prefix), writing each
/// chunk only after its tag verifies (a file `--out` is renamed into place only on success; stdout
/// cannot be taken back, see [`Output::finish`]). It checks the format version
/// byte first, and that every non-`Final` record is exactly [`SECRETSTREAM_CHUNK_BYTES`] long
/// (D-208). Stops as soon as a
/// [`Tag::Final`](dstu_core::crypto_secretstream::Tag::Final) chunk verifies, then checks for
/// trailing bytes - both an early EOF (no `Final` ever seen, via [`read_exact_or_truncated`]) and
/// leftover bytes after `Final` are rejected, not silently accepted.
fn decrypt_stream_records(
    dec: &mut dstu_core::crypto_secretstream::FileDecryptor,
    in_file: &mut impl std::io::Read,
    source: &Source,
    out: &mut Output,
) -> Result<(), CliError> {
    use dstu_core::crypto_secretstream::{CHUNK_BYTES, MAX_RECORD_BYTES};

    let mut plaintext = vec![0u8; CHUNK_BYTES];
    let mut buf = vec![0u8; MAX_RECORD_BYTES];
    loop {
        let want = dec.next_len();
        let got = fill_chunk(in_file, &mut buf[..want]).map_err(|e| source.io_error(&e))?;
        if got < want {
            let n = dec.finish(&mut plaintext)?;
            out.write_all(&plaintext[..n])?;
            return Ok(());
        }
        let n = dec.feed(&buf[..want], &mut plaintext)?;
        out.write_all(&plaintext[..n])?;
    }
}

/// Runs `encrypt`/`decrypt` over `dstu_core::crypto_secretstream` (T-40/T-70, `docs/DECISIONS.md` D-68 -
/// migrated from `dstu_core::crypto_secretbox`/D-51, which stays a separate library primitive, not
/// removed). Unlike the old `crypto_secretbox`-backed command, `--in` is read and `--out` is
/// written in [`SECRETSTREAM_CHUNK_BYTES`]-sized chunks (D-42) - peak memory stays bounded
/// regardless of `--in`'s size, on both `encrypt` and `decrypt`, matching `kupyna-digest`/
/// `strumok-crypt`'s existing streaming discipline. `--out` is written to a temp file next to it
/// first and only `std::fs::rename`d onto the real path once the whole stream verifies (`encrypt`
/// can only fail on OS-CSPRNG/IO errors, but `decrypt` can fail mid-stream on a tampered/truncated
/// `--in` - this keeps "no partial output on failure" true under genuine streaming I/O the same
/// way the old whole-buffer command got it for free).
///
/// **Breaking wire-format change from the old `crypto_secretbox`-backed command** (D-68) - a file
/// `encrypt` produced before this migration cannot be read by this `decrypt`, and vice versa.
/// Acceptable pre-1.0 (`README.md`'s pre-release banner), called out explicitly rather than left
/// implicit.
///
/// # Errors
///
/// Returns [`CliError::WrongLength`] if `--key` isn't exactly 32 bytes,
/// [`CliError::SecretstreamTruncated`] if `--in` (on `decrypt`) ends before a `Final` chunk is
/// read, [`CliError::SecretstreamVerifyFailed`] if a chunk fails authentication,
/// [`CliError::SecretstreamUnsupportedVersion`] if `--in` does not start with this build's format
/// version, [`CliError::SecretstreamUnknownTag`]/[`CliError::SecretstreamChunkTooLarge`]/
/// [`CliError::SecretstreamBadChunkLength`] for a malformed chunk record, [`CliError::SecretstreamTrailingData`] if bytes remain after `Final`, or
/// [`CliError::Io`] for file read/write failures - a file `--out` is left untouched on every error
/// path; with `--out -` an error after output was printed is [`CliError::StdoutIncomplete`].
pub fn run_secretstream_command(decrypt: bool, args: &SecretstreamArgs) -> Result<(), CliError> {
    let command = if decrypt { "decrypt" } else { "encrypt" };
    let (secret, named_inputs): (_, Vec<(&'static str, &std::path::Path)>) = match &args.credential
    {
        Credential::Key(path) => {
            let (_, key_bytes) = keyfile::read_key(path, command, &[KeyKind::Symmetric])?;
            let mut key_arr = zeroize::Zeroizing::new([0u8; SECRETSTREAM_KEY_LEN]);
            key_arr.copy_from_slice(&key_bytes);
            let key = dstu_core::crypto_secretstream::Key::from_bytes(*key_arr);
            (StreamSecret::Key(key), vec![("--key", path.as_path())])
        }
        Credential::PassphraseFile(path) => (
            StreamSecret::Passphrase(Some(passphrase::read_file(path)?)),
            vec![("--passphrase-file", path.as_path())],
        ),
        Credential::PassphraseTerminal => (StreamSecret::Passphrase(None), Vec::new()),
    };

    args.out_path.check_against(&named_inputs)?;
    args.out_path.precheck(&args.in_path, args.force)?;
    let create = || Output::create(&args.out_path, &args.in_path, args.force);
    if decrypt {
        run_secretstream_decrypt(secret, &args.in_path, create)
    } else {
        run_secretstream_encrypt(secret, &args.in_path, create)
    }
}

/// The two hash/key sizes shared by Kupyna (output width) and Strumok (key width) - `"256"`/
/// `"512"` either way, matching each algorithm's own variant naming (`Kupyna256`/`Kupyna512`,
/// `Strumok256`/`Strumok512`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashBits {
    B256,
    B512,
}

impl HashBits {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "256" => Some(Self::B256),
            "512" => Some(Self::B512),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DigestArgs {
    pub variant: HashBits,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `kupyna-digest`'s flags (`--variant`/`--in`/`--out` required, `--iterations` optional).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::UnknownVariant`], [`CliError::InvalidIterations`],
/// or [`CliError::UnknownFlag`] - same cases as [`parse_block_args`], minus the key/raw-schedule
/// flags Kupyna (unkeyed) has no use for.
pub fn parse_digest_args(args: &[String]) -> Result<DigestArgs, CliError> {
    let scanner = ArgScanner::scan(args, DIGEST_FLAGS.values, DIGEST_FLAGS.bools)?;
    Ok(DigestArgs {
        variant: scanner.variant(HashBits::parse)?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        iterations: scanner.iterations()?,
        force: scanner.bool_flag("--force"),
    })
}

/// Read-buffer size for `kupyna-digest`'s real (`iterations <= 1`) path - deliberately small so
/// peak memory stays bounded by this constant regardless of `--in`'s size, putting `hazmat::
/// kupyna`'s `Hasher` (T-83) to its actual intended use rather than just proving it exists. 8 KiB
/// is a conservative "small, safe default" I/O buffer size - large enough that per-`read()`-call
/// syscall overhead stays negligible, small enough to still be a genuine streaming bound rather
/// than "the whole file, just given a constant name."
const DIGEST_STREAM_CHUNK_BYTES: usize = 8 * 1024;

/// Chunk size for `kupyna-digest`'s benchmark path (`iterations > 1`, D-34). The file is still
/// read once, up front - re-reading it per iteration would reintroduce disk-cache-dependent I/O
/// noise into the very MB/s figure this path exists to measure - but each iteration re-hashes that
/// resident buffer through the same streaming `Hasher` used above, fed in much larger chunks tuned
/// for throughput rather than memory footprint (`update()` call overhead negligible against 1 MiB
/// of hashing work, unlike the 8 KiB streaming case above where memory is the actual constraint).
/// Produces byte-identical output to the one-shot `digest()` this replaced (chunk-invariance
/// proven directly at the `hazmat::kupyna` level, T-83), so this does not change any number
/// already recorded in `docs/PERFORMANCE.md`.
const DIGEST_BENCH_CHUNK_BYTES: usize = 1024 * 1024;

/// Runs `kupyna-digest`: hashes `--in` (arbitrary length - Kupyna has no block-size restriction on
/// its public API, unlike Kalyna), writes the digest to `--out`, and prints timing to stderr when
/// `iterations > 1`. `iterations <= 1` streams `--in` from disk in [`DIGEST_STREAM_CHUNK_BYTES`]-
/// sized chunks (real usage; the message is not re-read, so this is a single genuine pass);
/// `iterations > 1` is the D-34 benchmark path (see [`DIGEST_BENCH_CHUNK_BYTES`]'s doc comment for
/// why it reads once and re-hashes in memory instead).
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--in` can't be read or `--out` can't be written.
#[allow(clippy::cast_precision_loss)] // human-readable MB/s diagnostic, not exact at any realistic byte count
pub fn run_digest_command(args: &DigestArgs) -> Result<(), CliError> {
    use std::io::Read;

    let (out, out_file) = OutputFile::create(&args.out_path, Some(&args.in_path), args.force)?;

    let iterations = args.iterations.max(1);

    macro_rules! stream_from_disk {
        ($hasher:ty) => {{
            let mut file = std::fs::File::open(&args.in_path).map_err(|e| CliError::Io {
                path: args.in_path.clone(),
                message: e.to_string(),
            })?;
            let mut hasher = <$hasher>::new();
            let mut chunk = [0u8; DIGEST_STREAM_CHUNK_BYTES];
            let mut total_bytes: u64 = 0;
            loop {
                let n = file.read(&mut chunk).map_err(|e| CliError::Io {
                    path: args.in_path.clone(),
                    message: e.to_string(),
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&chunk[..n]);
                total_bytes += n as u64;
            }
            (hasher.finalize().to_vec(), total_bytes)
        }};
    }

    macro_rules! bench_in_memory {
        ($hasher:ty, $message:expr) => {{
            let mut out = None;
            for _ in 0..iterations {
                let mut hasher = <$hasher>::new();
                for chunk in $message.chunks(DIGEST_BENCH_CHUNK_BYTES) {
                    hasher.update(chunk);
                }
                out = Some(hasher.finalize().to_vec());
            }
            out.expect("iterations is clamped to at least 1 above")
        }};
    }

    let start;
    let digest: Vec<u8>;
    let total_bytes: u64;

    if iterations <= 1 {
        start = Instant::now();
        (digest, total_bytes) = match args.variant {
            HashBits::B256 => stream_from_disk!(Kupyna256Hasher),
            HashBits::B512 => stream_from_disk!(Kupyna512Hasher),
        };
    } else {
        let message = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
            path: args.in_path.clone(),
            message: e.to_string(),
        })?;
        total_bytes = message.len() as u64;
        start = Instant::now();
        digest = match args.variant {
            HashBits::B256 => bench_in_memory!(Kupyna256Hasher, message),
            HashBits::B512 => bench_in_memory!(Kupyna512Hasher, message),
        };
    }
    let elapsed = start.elapsed();

    out.write_all_and_commit(out_file, &digest)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        let mb_per_s = if per_op_ns == 0 {
            0.0
        } else {
            (total_bytes as f64) / (per_op_ns as f64 / 1e9) / 1e6
        };
        eprintln!(
            "iterations={} total_ns={} per_op_ns={per_op_ns} mb_per_s={mb_per_s:.2}",
            args.iterations,
            elapsed.as_nanos(),
        );
    }

    Ok(())
}

/// `hash`'s two modes (T-259, `docs/DECISIONS.md` D-215).
#[derive(Debug, PartialEq, Eq)]
pub enum HashArgs {
    /// `--in <path>`: print `<hex>  <path>` to stdout; `--in -` hashes stdin and prints `-`.
    File(Source),
    /// `--check <file>`: verify every `<hex>  <path>` line of a file; `--check -` reads the list
    /// from stdin.
    Check(Source),
}

/// Parses `hash`'s flags: exactly one of `--in`/`--check`. No `--variant` (fixed to Kupyna-256,
/// see [`run_hash_command`]) and no `--out`: the digest goes to stdout.
///
/// # Errors
///
/// Returns [`CliError::MissingOneOf`], [`CliError::ExclusiveFlags`] or another usage error.
pub fn parse_hash_args(args: &[String]) -> Result<HashArgs, CliError> {
    let scanner = ArgScanner::scan(args, HASH_FLAGS.values, HASH_FLAGS.bools)?;
    let input_opt = |flag| {
        if scanner.values.contains_key(flag) {
            scanner.input(flag).map(Some)
        } else {
            Ok(None)
        }
    };
    match (input_opt("--in")?, input_opt("--check")?) {
        (Some(source), None) => Ok(HashArgs::File(source)),
        (None, Some(list)) => Ok(HashArgs::Check(list)),
        (Some(_), Some(_)) => Err(CliError::ExclusiveFlags("in", "check")),
        (None, None) => Err(CliError::MissingOneOf("in", "check")),
    }
}

/// Upper bound on a `hash --check` file: it is untrusted input and is read whole.
const HASH_CHECK_LIST_MAX_BYTES: usize = 16 * 1024 * 1024;

/// One `<hex>  <path>` line of a `hash --check` file.
#[derive(Debug, PartialEq, Eq)]
struct CheckEntry {
    digest: [u8; 32],
    path: String,
}

#[derive(Debug, PartialEq, Eq)]
enum CheckListError {
    Empty,
    /// Starts with a UTF-16 byte-order mark: Windows PowerShell 5.1's `>` (D-215).
    Utf16,
    /// 1-based line number.
    Malformed(usize),
}

/// A path that round-trips through one checksum line and cannot move the terminal: UTF-8, no
/// control character (a newline would split the line, an escape sequence would be echoed).
fn is_printable_path(path: &str) -> bool {
    !path.is_empty() && !path.chars().any(char::is_control)
}

/// Parses a whole check file: one `<64 hex digits>  <path>` per line, upper- or lower-case hex, an
/// optional `\r` before each `\n`, the last `\n` optional, one leading UTF-8 byte-order mark
/// ignored. Anything else rejects the whole file.
fn parse_check_list(text: &[u8]) -> Result<Vec<CheckEntry>, CheckListError> {
    if text.starts_with(&[0xff, 0xfe]) || text.starts_with(&[0xfe, 0xff]) {
        return Err(CheckListError::Utf16);
    }
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    if text.is_empty() {
        return Err(CheckListError::Empty);
    }
    text.split(|&b| b == b'\n')
        .enumerate()
        .map(|(index, line)| {
            parse_check_line(line.strip_suffix(b"\r").unwrap_or(line))
                .ok_or(CheckListError::Malformed(index + 1))
        })
        .collect()
}

fn parse_check_line(line: &[u8]) -> Option<CheckEntry> {
    let (hex, rest) = line.split_at_checked(64)?;
    let path = std::str::from_utf8(rest.strip_prefix(b"  ")?).ok()?;
    if !is_printable_path(path) {
        return None;
    }
    let mut digest = [0u8; 32];
    for (byte, pair) in digest.iter_mut().zip(hex.chunks_exact(2)) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = u8::try_from(high << 4 | low).ok()?;
    }
    Some(CheckEntry {
        digest,
        path: path.to_string(),
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn stdout_error(e: &std::io::Error) -> CliError {
    CliError::Io {
        path: PathBuf::from("<stdout>"),
        message: e.to_string(),
    }
}

/// Writes all of `text` to stdout (the `completions` scripts and the `man` page, T-264).
fn write_stdout(text: &str) -> Result<(), CliError> {
    write_text(&mut std::io::stdout().lock(), text)
}

fn write_text(out: &mut impl std::io::Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| stdout_error(&e))
}

/// Runs `hash`. `--in`: prints `<hex>  <path>` (the path as given) to stdout, like `sha256sum`.
/// `--check`: reads such lines, hashes each listed file (relative paths against the working
/// directory) and prints `<path>: OK` or `<path>: FAILED`. Fixed to Kupyna-256 - no `--variant`
/// knob (D-47; Kupyna-256 is this project's default message hash, D-46). Files are streamed in
/// bounded chunks via [`hash_file_streamed`] (D-42), so there is no size limit.
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--in`, the check file or stdout fails,
/// [`CliError::HashPathUnprintable`] for a path that cannot be a checksum line,
/// [`CliError::HashCheckTooLarge`]/[`CliError::HashCheckEmpty`]/[`CliError::HashCheckMalformed`]
/// for a bad check file (nothing is hashed then), and [`CliError::HashCheckFailed`] if any listed
/// file does not match or cannot be read.
pub fn run_hash_command(args: &HashArgs) -> Result<(), CliError> {
    use std::io::Write as _;

    match args {
        HashArgs::File(source) => {
            let shown = match source {
                Source::Stdin => "-",
                Source::File(path) => path
                    .to_str()
                    .filter(|p| is_printable_path(p))
                    .ok_or_else(|| CliError::HashPathUnprintable(path.clone()))?,
            };
            let digest = hash_file_streamed(source)?;
            let mut out = std::io::stdout().lock();
            writeln!(out, "{}  {shown}", hex_lower(&digest))
                .and_then(|()| out.flush())
                .map_err(|e| stdout_error(&e))
        }
        HashArgs::Check(list) => run_hash_check(list),
    }
}

fn read_check_list(list: &Source) -> Result<Vec<u8>, CliError> {
    use std::io::Read;

    let mut text = Vec::new();
    list.open()?
        .take(HASH_CHECK_LIST_MAX_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|e| list.io_error(&e))?;
    if text.len() > HASH_CHECK_LIST_MAX_BYTES {
        return Err(CliError::HashCheckTooLarge {
            path: list.label(),
            limit: HASH_CHECK_LIST_MAX_BYTES,
        });
    }
    Ok(text)
}

fn run_hash_check(list: &Source) -> Result<(), CliError> {
    use std::io::Write as _;

    let entries = parse_check_list(&read_check_list(list)?).map_err(|e| match e {
        CheckListError::Empty => CliError::HashCheckEmpty(list.label()),
        CheckListError::Utf16 => CliError::HashCheckUtf16(list.label()),
        CheckListError::Malformed(line) => CliError::HashCheckMalformed {
            path: list.label(),
            line,
        },
    })?;
    let mut out = std::io::stdout().lock();
    let mut failed = 0;
    for entry in &entries {
        // An untrusted list must not consume or wait on the caller's stdin (D-217 addendum).
        if entry.path == "-" {
            failed += 1;
            writeln!(
                out,
                "-: FAILED (stdin is not read from a check list; hash it with `hash --in -`, or write ./- for a file named -)"
            )
            .map_err(|e| stdout_error(&e))?;
            continue;
        }
        // T-303: opening is what waits (a console, a FIFO, a tty), never ends (`/dev/zero`) or
        // connects (a UNC host), so only a path already known to be a local regular file is
        // opened. A swap between this check and the open is not covered.
        if let Err(reason) = check_list_entry_is_local_file(std::path::Path::new(&entry.path)) {
            failed += 1;
            writeln!(out, "{}: FAILED ({reason})", entry.path).map_err(|e| stdout_error(&e))?;
            continue;
        }
        let status = match hash_file_streamed(&Source::File(PathBuf::from(&entry.path))) {
            // A file digest is public: no constant-time comparison needed.
            Ok(digest) if digest == entry.digest => "OK".to_string(),
            Ok(_) => "FAILED".to_string(),
            Err(CliError::Io { message, .. }) => format!("FAILED (cannot read: {message})"),
            Err(e) => format!("FAILED (cannot read: {e})"),
        };
        if status != "OK" {
            failed += 1;
        }
        writeln!(out, "{}: {status}", entry.path).map_err(|e| stdout_error(&e))?;
    }
    out.flush().map_err(|e| stdout_error(&e))?;
    if failed > 0 {
        return Err(CliError::HashCheckFailed {
            failed,
            total: entries.len(),
        });
    }
    Ok(())
}

/// `Ok` only for a local regular file (T-303). On Windows a path with a prefix other than a drive
/// letter (`\\host\share`, `\\?\`, `\\.\`) or starting `\??\` is refused before any file-system
/// call, which for a UNC path would already connect to the host. A `metadata` failure is reported
/// as is, without trying to read the path anyway.
fn check_list_entry_is_local_file(path: &std::path::Path) -> Result<(), String> {
    const REFUSED: &str = "not a local regular file; a check list only names local files";
    #[cfg(windows)]
    {
        let mut components = path.components();
        match components.next() {
            Some(std::path::Component::Prefix(prefix))
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) =>
            {
                return Err(REFUSED.to_string());
            }
            // `\??\` is the NT object namespace, which Win32 passes through to UNC hosts, pipes
            // and devices; `Path` parses it as a root followed by a `??` name, not as a prefix.
            Some(std::path::Component::RootDir)
                if components.next() == Some(std::path::Component::Normal("??".as_ref())) =>
            {
                return Err(REFUSED.to_string());
            }
            _ => {}
        }
    }
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(REFUSED.to_string()),
        Err(e) => Err(format!("cannot read: {e}")),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeygenArgs {
    pub out_path: PathBuf,
}

/// Parses `keygen`'s flags (`--out`, required - no other flag exists; there is nothing to
/// configure about a random 32-byte key).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] or [`CliError::UnknownFlag`].
pub fn parse_keygen_args(args: &[String]) -> Result<KeygenArgs, CliError> {
    let scanner = ArgScanner::scan(args, OUT_ONLY_FLAGS.values, OUT_ONLY_FLAGS.bools)?;
    Ok(KeygenArgs {
        out_path: scanner.secret_key_path("--out")?,
    })
}

/// Runs `keygen`: draws a fresh 32-byte key from the OS CSPRNG
/// ([`dstu_core::crypto_secretstream::Key::generate`]) and writes it raw to `--out` - the same
/// 32-byte format `encrypt`/`decrypt --key` already expects, closing the gap
/// `docs/user-journey-gaps.md` named (persona 1's first action had no CLI path before this: both
/// crate READMEs only said "generate one via any 32-byte-CSPRNG source," no command to do it).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written (e.g. it names a directory).
pub fn run_keygen_command(args: &KeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_secretstream::Key::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Symmetric, key.as_bytes()),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeyImportArgs {
    pub kind: KeyKind,
    pub in_path: PathBuf,
    /// Stdout (`--out -`) only for a public kind (R7).
    pub out_path: Sink,
}

/// Parses `key-import`'s flags (`--kind`/`--in`/`--out`, all required).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::UnknownKeyKind`] or [`CliError::UnknownFlag`].
pub fn parse_key_import_args(args: &[String]) -> Result<KeyImportArgs, CliError> {
    let scanner = ArgScanner::scan(args, KEY_IMPORT_FLAGS.values, KEY_IMPORT_FLAGS.bools)?;
    let kind = scanner.key_kind()?;
    if raw_key_layout(kind).is_none() {
        return Err(CliError::KeyKindNotImportable(kind));
    }
    let in_path = scanner.path("--in")?;
    let out_path = if kind.is_secret() {
        Sink::File(scanner.secret_key_path("--out")?)
    } else {
        scanner.output("--out")?
    };
    Ok(KeyImportArgs {
        kind,
        in_path,
        out_path,
    })
}

/// The raw 0.4-and-older file layout of `kind`: its length, plus D-186's leading curve byte for a
/// verifying key. `None` for a kind that postdates the raw format (m=431, T-338).
fn raw_key_layout(kind: KeyKind) -> Option<(LengthOf, usize, Option<u8>)> {
    Some(match kind {
        KeyKind::Symmetric => (LengthOf::Key, 32, None),
        KeyKind::Sign163Secret | KeyKind::Sign257Secret => {
            (LengthOf::SigningKey, kind.key_len(), None)
        }
        KeyKind::Sign431Secret | KeyKind::Sign431Public => return None,
        KeyKind::Sign163Public => (
            LengthOf::VerifyingKey,
            43,
            Some(dstu_core::crypto_sign::CurveId::M163.to_byte()),
        ),
        KeyKind::Sign257Public => (
            LengthOf::VerifyingKey,
            67,
            Some(dstu_core::crypto_sign::CurveId::M257.to_byte()),
        ),
        KeyKind::Box256Secret => (LengthOf::BoxSecretKey, 32, None),
        KeyKind::Box256Public => (LengthOf::BoxPublicKey, 32, None),
        KeyKind::Box384Secret => (LengthOf::Box384SecretKey, 48, None),
        KeyKind::Box384Public => (LengthOf::Box384PublicKey, 48, None),
        KeyKind::Box512Secret => (LengthOf::Box512SecretKey, 64, None),
        KeyKind::Box512Public => (LengthOf::Box512PublicKey, 64, None),
    })
}

fn key_array<const N: usize>(key: &[u8]) -> zeroize::Zeroizing<[u8; N]> {
    let mut out = zeroize::Zeroizing::new([0u8; N]);
    out.copy_from_slice(key);
    out
}

/// Validates `key` as `kind` the same way the commands that use it will, and returns the check
/// value of the matching public key for a sign/box secret key.
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
fn validate_imported_key(kind: KeyKind, key: &[u8]) -> Result<Option<String>, CliError> {
    Ok(match kind {
        // m=431 kinds never reach here: parse_key_import_args refuses them.
        KeyKind::Symmetric
        | KeyKind::Sign163Public
        | KeyKind::Sign257Public
        | KeyKind::Sign431Secret
        | KeyKind::Sign431Public => None,
        KeyKind::Sign163Secret => {
            let sk = dstu_core::crypto_sign::SigningKey::from_bytes(&key_array::<21>(key))
                .ok_or(CliError::SignKeyInvalid)?;
            let pk = sk.verifying_key().to_uncompressed_bytes();
            Some(keyfile::check_hex(KeyKind::Sign163Public, &pk))
        }
        KeyKind::Sign257Secret => {
            let sk = dstu_core::crypto_sign257::SigningKey::from_bytes(&key_array::<33>(key))
                .ok_or(CliError::SignKeyInvalid)?;
            let pk = sk.verifying_key().to_uncompressed_bytes();
            Some(keyfile::check_hex(KeyKind::Sign257Public, &pk))
        }
        KeyKind::Box256Secret => {
            let sk = dstu_core::crypto_box::SecretKey::from_bytes(&key_array::<32>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            Some(keyfile::check_hex(
                KeyKind::Box256Public,
                &sk.public_key().to_bytes(),
            ))
        }
        KeyKind::Box256Public => {
            dstu_core::crypto_box::PublicKey::from_bytes(&key_array::<32>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            None
        }
        KeyKind::Box384Secret => {
            let sk = dstu_core::crypto_box384::SecretKey::from_bytes(&key_array::<48>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            Some(keyfile::check_hex(
                KeyKind::Box384Public,
                &sk.public_key().to_bytes(),
            ))
        }
        KeyKind::Box384Public => {
            dstu_core::crypto_box384::PublicKey::from_bytes(&key_array::<48>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            None
        }
        KeyKind::Box512Secret => {
            let sk = dstu_core::crypto_box512::SecretKey::from_bytes(&key_array::<64>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            Some(keyfile::check_hex(
                KeyKind::Box512Public,
                &sk.public_key().to_bytes(),
            ))
        }
        KeyKind::Box512Public => {
            dstu_core::crypto_box512::PublicKey::from_bytes(&key_array::<64>(key))
                .ok_or(CliError::BoxKeyInvalid)?;
            None
        }
    })
}

/// Runs `key-import` (`docs/TASKS.md` T-256, K2 (a)): converts one raw key file written by
/// uacrypt 0.4 or older into a typed key file (D-212). `--kind` is the only place a key kind is
/// ever typed by hand, so the raw bytes are validated exactly as the commands using them will
/// validate them, and the report line on stderr gives the new file's check value - and, for a
/// secret key, its public key's check value, to compare with a public key already shared.
///
/// # Errors
///
/// [`CliError::Io`]/[`CliError::WrongLength`] for the raw file, [`CliError::KeyImportCurveByte`]
/// for a verifying key of the other curve, [`CliError::SignKeyInvalid`]/
/// [`CliError::BoxKeyInvalid`] for invalid key bytes, and
/// [`CliError::KeyFileExists`] if `--out` exists.
pub fn run_key_import_command(args: &KeyImportArgs) -> Result<(), CliError> {
    let kind = args.kind;
    let (what, len, curve_byte) =
        raw_key_layout(kind).ok_or(CliError::KeyKindNotImportable(kind))?;
    let raw = zeroize::Zeroizing::new(read_exact_file(&args.in_path, what, len)?);
    let key = match curve_byte {
        Some(expected) if raw[0] != expected => {
            return Err(CliError::KeyImportCurveByte {
                path: args.in_path.clone(),
                kind,
                byte: raw[0],
            })
        }
        Some(_) => &raw[1..],
        None => &raw[..],
    };
    let public_check = validate_imported_key(kind, key)?;
    let line = keyfile::encode(kind, key);
    write_key_output(&args.out_path, &line)?;
    let destination = match &args.out_path {
        Sink::Stdout => PathBuf::from("stdout"),
        Sink::File(path) => path.clone(),
    };
    let public_note = public_check
        .map(|check| format!("; its public key has check {check}"))
        .unwrap_or_default();
    eprintln!(
        "wrote {} to {} (check {}){public_note}",
        keyfile::label(kind),
        destination.display(),
        keyfile::check_hex(kind, key)
    );
    Ok(())
}

/// Read-buffer size for streaming a message through Kupyna on `sign`/`verify`'s behalf
/// (`docs/TASKS.md` T-124) - same constant value and same reasoning as `kupyna-digest`'s own
/// [`DIGEST_STREAM_CHUNK_BYTES`] (D-42): `dstu_core::crypto_sign::SigningKey::sign_digest`/
/// `VerifyingKey::verify_digest` (T-113) exist specifically so a caller can hash a large message
/// incrementally instead of loading it whole, so `sign`/`verify` use them rather than
/// `SigningKey::sign`/`VerifyingKey::verify`'s own whole-message convenience wrappers.
const SIGN_STREAM_CHUNK_BYTES: usize = 8 * 1024;

/// Feeds a file or stdin to `update` in [`SIGN_STREAM_CHUNK_BYTES`]-sized chunks.
fn stream_source(source: &Source, mut update: impl FnMut(&[u8])) -> Result<(), CliError> {
    let mut input = source.open()?;
    let mut chunk = [0u8; SIGN_STREAM_CHUNK_BYTES];
    loop {
        let n = match input.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(source.io_error(&e)),
        };
        if n == 0 {
            return Ok(());
        }
        update(&chunk[..n]);
    }
}

/// Hashes a file or stdin with Kupyna-256 in bounded chunks, for `hash`.
fn hash_file_streamed(source: &Source) -> Result<[u8; 32], CliError> {
    let mut hasher = Kupyna256Hasher::new();
    stream_source(source, |chunk| hasher.update(chunk))?;
    Ok(hasher.finalize())
}

/// Hashes a file or stdin with Kupyna-384 in bounded chunks, for m=431 `sign`/`verify` (T-338).
/// `None` for an empty message, as in [`message_digest256`].
fn message_digest384(source: &Source) -> Result<Option<[u8; 48]>, CliError> {
    let mut hasher = Kupyna384Hasher::new();
    let mut empty = true;
    stream_source(source, |chunk| {
        empty &= chunk.is_empty();
        hasher.update(chunk);
    })?;
    Ok((!empty).then(|| hasher.finalize()))
}

/// [`hash_file_streamed`] for m=163 and m=257 `sign`/`verify`. `None` for an empty message, which
/// DSTU 4145 does not sign: `sign_digest` gets only the hash and cannot see it (D-287).
fn message_digest256(source: &Source) -> Result<Option<[u8; 32]>, CliError> {
    let mut hasher = Kupyna256Hasher::new();
    let mut empty = true;
    stream_source(source, |chunk| {
        empty &= chunk.is_empty();
        hasher.update(chunk);
    })?;
    Ok((!empty).then(|| hasher.finalize()))
}

/// Runs `op` `iterations` times (at least once) and returns its last result and the time taken.
fn timed<T>(iterations: u32, mut op: impl FnMut() -> T) -> (T, std::time::Duration) {
    let start = Instant::now();
    let mut result = op();
    for _ in 1..iterations {
        result = op();
    }
    (result, start.elapsed())
}

/// A signing key of any of the three curves; the key file's kind decides which (T-257, D-213). Like
/// [`AnyVerifyingKey`], a `uacrypt`-only dispatch enum: the library types stay separate (D-186).
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
enum AnySigningKey {
    M163(dstu_core::crypto_sign::SigningKey),
    M257(dstu_core::crypto_sign257::SigningKey),
    M431(dstu_core::crypto_sign431::SigningKey),
}

impl AnySigningKey {
    fn warn_if_m163(&self) {
        if matches!(self, AnySigningKey::M163(_)) {
            warn_weak_curve();
        }
    }

    /// Hashes `source` with the curve's digest (Kupyna-384 for m=431, Kupyna-256 otherwise) and
    /// signs it `iterations` times. Returns `s || r` (42, 66 or 108 bytes) and the signing time.
    fn sign_source(
        &self,
        source: &Source,
        iterations: u32,
    ) -> Result<(Vec<u8>, std::time::Duration), CliError> {
        Ok(match self {
            AnySigningKey::M163(k) => {
                let digest = message_digest256(source)?.ok_or(CliError::SignEmptyMessage)?;
                timed(iterations, || k.sign_digest(&digest).to_bytes().to_vec())
            }
            AnySigningKey::M257(k) => {
                let digest = message_digest256(source)?.ok_or(CliError::SignEmptyMessage)?;
                timed(iterations, || k.sign_digest(&digest).to_bytes().to_vec())
            }
            AnySigningKey::M431(k) => {
                let digest = message_digest384(source)?.ok_or(CliError::SignEmptyMessage)?;
                timed(iterations, || k.sign_digest(&digest).to_bytes().to_vec())
            }
        })
    }

    /// The matching verifying key as a typed key line of the same curve.
    fn verifying_key_line(&self) -> zeroize::Zeroizing<Vec<u8>> {
        match self {
            AnySigningKey::M163(k) => keyfile::encode(
                KeyKind::Sign163Public,
                &k.verifying_key().to_uncompressed_bytes(),
            ),
            AnySigningKey::M257(k) => keyfile::encode(
                KeyKind::Sign257Public,
                &k.verifying_key().to_uncompressed_bytes(),
            ),
            AnySigningKey::M431(k) => keyfile::encode(
                KeyKind::Sign431Public,
                &k.verifying_key().to_uncompressed_bytes(),
            ),
        }
    }
}

/// Reads a signing key of any curve and validates it with that curve's
/// `SigningKey::from_bytes`.
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
fn read_signing_key(
    path: &std::path::Path,
    command: &'static str,
) -> Result<AnySigningKey, CliError> {
    let (kind, bytes) = keyfile::read_key(
        path,
        command,
        &[
            KeyKind::Sign257Secret,
            KeyKind::Sign431Secret,
            KeyKind::Sign163Secret,
        ],
    )?;
    let key = match kind {
        KeyKind::Sign163Secret => {
            dstu_core::crypto_sign::SigningKey::from_bytes(&key_array::<21>(&bytes))
                .map(AnySigningKey::M163)
        }
        KeyKind::Sign431Secret => {
            dstu_core::crypto_sign431::SigningKey::from_bytes(&key_array::<54>(&bytes))
                .map(AnySigningKey::M431)
        }
        KeyKind::Sign257Secret => {
            dstu_core::crypto_sign257::SigningKey::from_bytes(&key_array::<33>(&bytes))
                .map(AnySigningKey::M257)
        }
        // read_key admits only the three kinds above; anything else fails closed.
        _ => None,
    };
    key.ok_or(CliError::SignKeyInvalid)
}

/// Printed once by every command that generates an m=163 key or signs, verifies or derives with one
/// (T-332, D-274; `key-import` converts and stays silent): stderr only, so a key or signature
/// written to stdout stays clean, and only once every check that can refuse the command has passed,
/// `--in` opened and read included, so a refused command prints its error alone.
const M163_WARNING: &str = "uacrypt: warning: DSTU 4145 m=163 gives only about 80-bit security and is not recommended - use an m=257 key from `uacrypt sign-keygen` (docs/SECURITY.md)";

fn warn_weak_curve() {
    eprintln!("{M163_WARNING}");
}

#[derive(Debug, PartialEq, Eq)]
pub struct SignKeygenArgs {
    pub out_path: PathBuf,
}

/// Parses `sign-keygen`'s flags (`--out`, required - no other flag exists; there is nothing to
/// configure about a randomly generated signing key, `docs/DECISIONS.md` D-72).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] or [`CliError::UnknownFlag`].
pub fn parse_sign_keygen_args(args: &[String]) -> Result<SignKeygenArgs, CliError> {
    let scanner = ArgScanner::scan(args, OUT_ONLY_FLAGS.values, OUT_ONLY_FLAGS.bools)?;
    Ok(SignKeygenArgs {
        out_path: scanner.secret_key_path("--out")?,
    })
}

/// Runs `sign-keygen163`: draws a fresh m=163 signing key via rejection sampling against the curve
/// order ([`dstu_core::crypto_sign::SigningKey::generate`], `docs/TASKS.md` T-122/D-72), writes its
/// raw 21-byte encoding to `--out`, then prints the weak-curve warning (T-332, D-274). A separate
/// command from `keygen` rather than a `--type` flag on it - a flag choosing between two
/// incompatible key shapes is exactly the kind of knob D-47's "delete the knob" criterion avoids.
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written (e.g. it names a directory).
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
pub fn run_sign_keygen163_command(args: &SignKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_sign::SigningKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Sign163Secret, &key.to_bytes()[..]),
    )?;
    warn_weak_curve();
    Ok(())
}

/// Runs `sign-keygen` (and its older name `sign-keygen257`): the m=257 sibling of
/// [`run_sign_keygen163_command`], writing the raw 33-byte private scalar. The default since
/// T-332/D-274. A separate command, not a `--curve` flag, same `box-keygen512` precedent
/// `BOX_KEYGEN512_HELP` already documents (`docs/TASKS.md` T-199).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written.
pub fn run_sign_keygen257_command(args: &SignKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_sign257::SigningKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Sign257Secret, &key.to_bytes()[..]),
    )
}

/// Runs `sign-keygen431`: an m=431 signing key (about 192-bit with its Kupyna-384 digest, T-338,
/// D-280), the raw 54-byte private scalar in a typed key file. An option beside `sign-keygen`,
/// which stays m=257 because that is the curve Ukrainian qualified signatures use.
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written.
pub fn run_sign_keygen431_command(args: &SignKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_sign431::SigningKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Sign431Secret, &key.to_bytes()[..]),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct SignPubkeyArgs {
    pub key_path: PathBuf,
    /// A new file, or stdout for `--out -` (a public key line, T-260).
    pub out_path: Sink,
}

/// Parses `sign-pubkey`'s flags (`--key`/`--out`, both required).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] or [`CliError::UnknownFlag`].
pub fn parse_sign_pubkey_args(args: &[String]) -> Result<SignPubkeyArgs, CliError> {
    let scanner = ArgScanner::scan(args, PUBKEY_FLAGS.values, PUBKEY_FLAGS.bools)?;
    Ok(SignPubkeyArgs {
        key_path: scanner.path("--key")?,
        out_path: scanner.output("--out")?,
    })
}

/// Runs `sign-pubkey`: reads a signing key of any curve from `--key`, derives `Q = -d*G`
/// (`SigningKey::verifying_key`), and writes it to `--out` as a verifying-key line of the same
/// curve (D-212), the format `verify --key` expects.
///
/// # Errors
///
/// Returns [`CliError::Io`] or a key-file error for file problems, or
/// [`CliError::SignKeyInvalid`] if `--key` isn't a valid signing key.
pub fn run_sign_pubkey_command(args: &SignPubkeyArgs) -> Result<(), CliError> {
    let signing_key = read_signing_key(&args.key_path, "sign-pubkey")?;
    let line = signing_key.verifying_key_line();
    write_key_output(&args.out_path, &line)?;
    signing_key.warn_if_m163();
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct SignArgs {
    pub key_path: PathBuf,
    pub in_path: Source,
    pub out_path: Sink,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `sign`'s flags (`--key`/`--in`/`--out` required, `--iterations` optional - benchmarking
/// only, same shape as [`parse_digest_args`]: no `--raw-schedule`, since signing has no key-
/// schedule step to cache/redo, the same reason `kupyna-digest`/`kalyna-kw` don't have one either).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::InvalidIterations`], or [`CliError::UnknownFlag`].
pub fn parse_sign_args(args: &[String]) -> Result<SignArgs, CliError> {
    let scanner = ArgScanner::scan(args, SIGN_FLAGS.values, SIGN_FLAGS.bools)?;
    let key_path = scanner.path("--key")?;
    let in_path = scanner.input("--in")?;
    let (out_path, force) = scanner.output_and_force()?;
    Ok(SignArgs {
        key_path,
        in_path,
        out_path,
        iterations: scanner.iterations()?,
        force,
    })
}

/// Runs `sign`: hashes `--in` in bounded-memory chunks with the key's digest (Kupyna-384 for m=431,
/// Kupyna-256 otherwise; D-42), signs the digest with `--key` of any curve
/// (`SigningKey::sign_digest`, deterministic nonce - D-46), and writes the `s || r` signature to
/// `--out` (42 bytes for m=163, 66 for m=257, 108 for m=431; the key's kind picks the curve, T-257). `iterations > 1` is the D-34 benchmark path: the
/// message is hashed once (matching `openssl speed`'s own methodology of signing one fixed digest
/// repeatedly, not re-hashing per call, `docs/DECISIONS.md` D-106's extension note), then only the
/// `sign_digest` call itself is timed in a loop, key parsed once outside it (D-80's cached-schedule
/// lesson).
///
/// # Errors
///
/// Returns [`CliError::Io`]/[`CliError::WrongLength`] for file problems, [`CliError::SignKeyInvalid`]
/// if `--key` isn't a valid signing key, or [`CliError::SignEmptyMessage`] for an empty message.
#[allow(clippy::cast_precision_loss)] // human-readable ops/s diagnostic, not exact at any realistic count
pub fn run_sign_command(args: &SignArgs) -> Result<(), CliError> {
    let signing_key = read_signing_key(&args.key_path, "sign")?;
    args.out_path.check_against(&[("--key", &args.key_path)])?;
    let mut out = Output::create(&args.out_path, &args.in_path, args.force)?;
    let (sig, elapsed) = signing_key.sign_source(&args.in_path, args.iterations.max(1))?;
    signing_key.warn_if_m163();

    let written = out.write_all(&sig);
    out.finish(written)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        let ops_per_s = if per_op_ns == 0 {
            0.0
        } else {
            1e9 / (per_op_ns as f64)
        };
        eprintln!(
            "iterations={} total_ns={} per_op_ns={per_op_ns} ops_per_s={ops_per_s:.2}",
            args.iterations,
            elapsed.as_nanos(),
        );
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyArgs {
    pub key_path: PathBuf,
    pub in_path: Source,
    pub sig_path: PathBuf,
    pub iterations: u32,
}

/// Parses `verify`'s flags (`--key`/`--in`/`--sig` required, `--iterations` optional -
/// benchmarking only, same no-`--raw-schedule` shape as [`parse_sign_args`]).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::InvalidIterations`], or [`CliError::UnknownFlag`].
pub fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, CliError> {
    let scanner = ArgScanner::scan(args, VERIFY_FLAGS.values, VERIFY_FLAGS.bools)?;
    Ok(VerifyArgs {
        key_path: scanner.path("--key")?,
        in_path: scanner.input("--in")?,
        sig_path: scanner.path("--sig")?,
        iterations: scanner.iterations()?,
    })
}

/// Which curve a `verify --key` file's own leading tag byte selected, holding the matching
/// verifying key - `uacrypt`'s own dispatch enum, not part of `dstu-core`'s public API (the
/// library's `crypto_sign`/`crypto_sign257` types stay distinct and untagged, D-186's own
/// reasoning for why that split lives here, not in the library).
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
enum AnyVerifyingKey {
    M163(dstu_core::crypto_sign::VerifyingKey),
    M257(dstu_core::crypto_sign257::VerifyingKey),
    M431(dstu_core::crypto_sign431::VerifyingKey),
}

/// The longest signature `verify` accepts: `m=431`'s `s || r`.
const MAX_SIGNATURE_BYTES: usize = dstu_core::crypto_sign431::SIGNATURE_BYTES;

#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
impl AnyVerifyingKey {
    fn warn_if_m163(&self) {
        if matches!(self, AnyVerifyingKey::M163(_)) {
            warn_weak_curve();
        }
    }

    fn signature_len(&self) -> usize {
        match self {
            AnyVerifyingKey::M163(_) => 42,
            AnyVerifyingKey::M257(_) => 66,
            AnyVerifyingKey::M431(_) => MAX_SIGNATURE_BYTES,
        }
    }

    fn curve_label(&self) -> &'static str {
        match self {
            AnyVerifyingKey::M163(_) => "m=163",
            AnyVerifyingKey::M257(_) => "m=257",
            AnyVerifyingKey::M431(_) => "m=431",
        }
    }

    /// Hashes `source` with the curve's digest and verifies `sig_bytes` `iterations` times.
    /// Returns the verdict and the verifying time.
    fn verify_source(
        &self,
        source: &Source,
        sig_bytes: &[u8],
        iterations: u32,
    ) -> Result<(bool, std::time::Duration), CliError> {
        let wrong_length = || CliError::WrongLength {
            what: LengthOf::Signature,
            expected: self.signature_len(),
            actual: sig_bytes.len(),
        };
        Ok(match self {
            AnyVerifyingKey::M163(k) => {
                let arr: [u8; 42] = sig_bytes.try_into().map_err(|_| wrong_length())?;
                let sig = dstu_core::crypto_sign::Signature::from_bytes(&arr);
                let digest = message_digest256(source)?;
                timed(iterations, || {
                    digest.is_some_and(|d| k.verify_digest(&d, &sig))
                })
            }
            AnyVerifyingKey::M257(k) => {
                let arr: [u8; 66] = sig_bytes.try_into().map_err(|_| wrong_length())?;
                let sig = dstu_core::crypto_sign257::Signature::from_bytes(&arr);
                let digest = message_digest256(source)?;
                timed(iterations, || {
                    digest.is_some_and(|d| k.verify_digest(&d, &sig))
                })
            }
            AnyVerifyingKey::M431(k) => {
                let arr: [u8; 108] = sig_bytes.try_into().map_err(|_| wrong_length())?;
                let sig = dstu_core::crypto_sign431::Signature::from_bytes(&arr);
                let digest = message_digest384(source)?;
                timed(iterations, || {
                    digest.is_some_and(|d| k.verify_digest(&d, &sig))
                })
            }
        })
    }
}

/// Reads `verify --key`: a verifying key of any curve (D-212 - the key line's prefix names
/// the curve, replacing D-186's leading tag byte).
#[allow(deprecated)] // uacrypt keeps legacy m=163 interop on purpose (T-332, T-334)
fn read_verifying_key(path: &std::path::Path) -> Result<AnyVerifyingKey, CliError> {
    let (kind, bytes) = keyfile::read_key(
        path,
        "verify",
        &[
            KeyKind::Sign257Public,
            KeyKind::Sign431Public,
            KeyKind::Sign163Public,
        ],
    )?;
    Ok(match kind {
        KeyKind::Sign163Public => AnyVerifyingKey::M163(
            dstu_core::crypto_sign::VerifyingKey::from_uncompressed_bytes(&key_array::<42>(&bytes)),
        ),
        KeyKind::Sign431Public => AnyVerifyingKey::M431(
            dstu_core::crypto_sign431::VerifyingKey::from_uncompressed_bytes(&key_array::<108>(
                &bytes,
            )),
        ),
        KeyKind::Sign257Public => AnyVerifyingKey::M257(
            dstu_core::crypto_sign257::VerifyingKey::from_uncompressed_bytes(&key_array::<66>(
                &bytes,
            )),
        ),
        // read_key admits only the three kinds above; anything else fails closed.
        _ => return Err(CliError::SignVerifyFailed),
    })
}

/// Runs `verify`: hashes `--in` in bounded-memory chunks with the key's digest (Kupyna-384 for
/// m=431, Kupyna-256 otherwise; D-42), reads `--key` as a verifying key of any curve (the key
/// line names it, D-212), then checks `--sig` against it. On a valid signature prints `Signature OK (DSTU 4145, m=...)` to
/// stderr and returns `Ok(())` (T-255); stdout stays empty. `iterations > 1` is the D-34
/// benchmark path, same shape as [`run_sign_command`]: hash/key/signature parsed once, only
/// `verify_digest` itself timed in a loop.
///
/// # Errors
///
/// Returns [`CliError::Io`] or a key-file error for `--key`, [`CliError::WrongLength`] if `--sig`
/// has the wrong length for the key's curve, or [`CliError::SignVerifyFailed`] if the signature
/// does not verify.
#[allow(clippy::cast_precision_loss)] // human-readable ops/s diagnostic, not exact at any realistic count
pub fn run_verify_command(args: &VerifyArgs) -> Result<(), CliError> {
    let verifying_key = read_verifying_key(&args.key_path)?;
    // T-304: a signature is 42, 66 or 108 bytes, so at most 109 are read - never a whole large
    // file.
    // A longer file reports its own size.
    let mut sig_bytes = Vec::with_capacity(MAX_SIGNATURE_BYTES + 1);
    std::fs::File::open(&args.sig_path)
        .and_then(|file| {
            std::io::Read::read_to_end(
                &mut std::io::Read::take(file, MAX_SIGNATURE_BYTES as u64 + 1),
                &mut sig_bytes,
            )
        })
        .map_err(|e| CliError::Io {
            path: args.sig_path.clone(),
            message: e.to_string(),
        })?;
    if sig_bytes.len() > MAX_SIGNATURE_BYTES {
        let actual = std::fs::metadata(&args.sig_path)
            .ok()
            .and_then(|meta| usize::try_from(meta.len()).ok())
            .filter(|&len| len > MAX_SIGNATURE_BYTES)
            .unwrap_or(sig_bytes.len());
        return Err(CliError::WrongLength {
            what: LengthOf::Signature,
            expected: verifying_key.signature_len(),
            actual,
        });
    }

    if sig_bytes.len() != verifying_key.signature_len() {
        return Err(CliError::WrongLength {
            what: LengthOf::Signature,
            expected: verifying_key.signature_len(),
            actual: sig_bytes.len(),
        });
    }
    let (ok, elapsed) =
        verifying_key.verify_source(&args.in_path, &sig_bytes, args.iterations.max(1))?;
    verifying_key.warn_if_m163();

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        let ops_per_s = if per_op_ns == 0 {
            0.0
        } else {
            1e9 / (per_op_ns as f64)
        };
        eprintln!(
            "iterations={} total_ns={} per_op_ns={per_op_ns} ops_per_s={ops_per_s:.2}",
            args.iterations,
            elapsed.as_nanos(),
        );
    }

    if ok {
        eprintln!("Signature OK (DSTU 4145, {})", verifying_key.curve_label());
        Ok(())
    } else {
        Err(CliError::SignVerifyFailed)
    }
}

/// A `crypto_box` secret key of any curve size; the key file's kind decides which (T-257, D-213).
enum AnyBoxSecret {
    L256(dstu_core::crypto_box::SecretKey),
    L384(dstu_core::crypto_box384::SecretKey),
    L512(dstu_core::crypto_box512::SecretKey),
}

/// Maps a `crypto_box`/`crypto_box384`/`crypto_box512` `OpenError` to `box-open`'s error for `curve`.
macro_rules! box_open_error {
    ($module:ident, $curve:expr) => {
        |e| match e {
            dstu_core::$module::OpenError::Truncated => CliError::BoxOpenTruncated($curve),
            dstu_core::$module::OpenError::InvalidCiphertext => CliError::BoxOpenFailed($curve),
            dstu_core::$module::OpenError::UnsupportedVersion => {
                CliError::BoxOpenUnsupportedVersion
            }
        }
    };
}

/// A `crypto_box` public key of any curve size; the key file's kind decides which (T-257, D-213).
enum AnyBoxPublic {
    L256(dstu_core::crypto_box::PublicKey),
    L384(dstu_core::crypto_box384::PublicKey),
    L512(dstu_core::crypto_box512::PublicKey),
}

impl AnyBoxSecret {
    fn curve_label(&self) -> &'static str {
        match self {
            AnyBoxSecret::L256(_) => "l(p)=256",
            AnyBoxSecret::L384(_) => "l(p)=384",
            AnyBoxSecret::L512(_) => "l(p)=512",
        }
    }

    fn public_key_line(&self) -> zeroize::Zeroizing<Vec<u8>> {
        match self {
            AnyBoxSecret::L256(k) => {
                keyfile::encode(KeyKind::Box256Public, &k.public_key().to_bytes())
            }
            AnyBoxSecret::L384(k) => {
                keyfile::encode(KeyKind::Box384Public, &k.public_key().to_bytes())
            }
            AnyBoxSecret::L512(k) => {
                keyfile::encode(KeyKind::Box512Public, &k.public_key().to_bytes())
            }
        }
    }

    /// `open` in memory - the `--iterations` benchmark path.
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, CliError> {
        let curve = self.curve_label();
        match self {
            AnyBoxSecret::L256(k) => {
                dstu_core::crypto_box::open(sealed, k).map_err(box_open_error!(crypto_box, curve))
            }
            AnyBoxSecret::L384(k) => dstu_core::crypto_box384::open(sealed, k)
                .map_err(box_open_error!(crypto_box384, curve)),
            AnyBoxSecret::L512(k) => dstu_core::crypto_box512::open(sealed, k)
                .map_err(box_open_error!(crypto_box512, curve)),
        }
    }

    /// The bytes [`Self::open_stream`] takes: the format version byte and the KEM ciphertext.
    fn open_stream_prefix_len(&self) -> usize {
        match self {
            AnyBoxSecret::L256(_) => dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES,
            AnyBoxSecret::L384(_) => dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES,
            AnyBoxSecret::L512(_) => dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES,
        }
    }

    /// Opens the KEM half of a v3 file (T-265); `prefix` is exactly
    /// [`Self::open_stream_prefix_len`] bytes.
    fn open_stream(
        &self,
        prefix: &[u8],
    ) -> Result<dstu_core::crypto_secretstream::FileDecryptor, CliError> {
        let curve = self.curve_label();
        match self {
            AnyBoxSecret::L256(k) => dstu_core::crypto_box::open_stream(&key_array(prefix), k)
                .map_err(box_open_error!(crypto_box, curve)),
            AnyBoxSecret::L384(k) => dstu_core::crypto_box384::open_stream(&key_array(prefix), k)
                .map_err(box_open_error!(crypto_box384, curve)),
            AnyBoxSecret::L512(k) => dstu_core::crypto_box512::open_stream(&key_array(prefix), k)
                .map_err(box_open_error!(crypto_box512, curve)),
        }
    }

    /// A stream-file error inside a box file, in `box-open`'s own words: a cut file is truncated,
    /// any other format or authentication error is "authentication failed" (the core's error
    /// collapsing, D-169); I/O errors pass through.
    fn stream_error(&self, err: CliError) -> CliError {
        match err {
            CliError::SecretstreamTruncated => CliError::BoxOpenTruncated(self.curve_label()),
            CliError::SecretstreamVerifyFailed
            | CliError::SecretstreamUnsupportedVersion(_)
            | CliError::SecretstreamChunkTooLarge
            | CliError::SecretstreamBadChunkLength
            | CliError::SecretstreamUnknownTag
            | CliError::SecretstreamTrailingData => CliError::BoxOpenFailed(self.curve_label()),
            other => other,
        }
    }
}

impl AnyBoxPublic {
    fn seal(&self, message: &[u8]) -> Result<Vec<u8>, CliError> {
        match self {
            AnyBoxPublic::L256(k) => {
                dstu_core::crypto_box::seal(message, k).map_err(|e| CliError::Random(e.to_string()))
            }
            AnyBoxPublic::L384(k) => dstu_core::crypto_box384::seal(message, k)
                .map_err(|e| CliError::Random(e.to_string())),
            AnyBoxPublic::L512(k) => dstu_core::crypto_box512::seal(message, k)
                .map_err(|e| CliError::Random(e.to_string())),
        }
    }

    /// Starts a v3 file (T-265): the record encryptor and the prefix to write first.
    fn seal_stream(
        &self,
    ) -> Result<(dstu_core::crypto_secretstream::FileEncryptor, Vec<u8>), CliError> {
        match self {
            AnyBoxPublic::L256(k) => dstu_core::crypto_box::seal_stream(k)
                .map(|(enc, prefix)| (enc, prefix.to_vec()))
                .map_err(|e| CliError::Random(e.to_string())),
            AnyBoxPublic::L384(k) => dstu_core::crypto_box384::seal_stream(k)
                .map(|(enc, prefix)| (enc, prefix.to_vec()))
                .map_err(|e| CliError::Random(e.to_string())),
            AnyBoxPublic::L512(k) => dstu_core::crypto_box512::seal_stream(k)
                .map(|(enc, prefix)| (enc, prefix.to_vec()))
                .map_err(|e| CliError::Random(e.to_string())),
        }
    }
}

/// Reads a `crypto_box` secret key of any curve size and validates it with that curve's
/// `SecretKey::from_bytes`.
fn read_box_secret_key(
    path: &std::path::Path,
    command: &'static str,
) -> Result<AnyBoxSecret, CliError> {
    let (kind, bytes) = keyfile::read_key(
        path,
        command,
        &[
            KeyKind::Box256Secret,
            KeyKind::Box384Secret,
            KeyKind::Box512Secret,
        ],
    )?;
    let key = match kind {
        KeyKind::Box256Secret => {
            dstu_core::crypto_box::SecretKey::from_bytes(&key_array::<32>(&bytes))
                .map(AnyBoxSecret::L256)
        }
        KeyKind::Box384Secret => {
            dstu_core::crypto_box384::SecretKey::from_bytes(&key_array::<48>(&bytes))
                .map(AnyBoxSecret::L384)
        }
        _ => dstu_core::crypto_box512::SecretKey::from_bytes(&key_array::<64>(&bytes))
            .map(AnyBoxSecret::L512),
    };
    key.ok_or(CliError::BoxKeyInvalid)
}

/// Reads a `crypto_box` public key of any curve size and validates it with that curve's
/// `PublicKey::from_bytes`.
fn read_box_public_key(
    path: &std::path::Path,
    command: &'static str,
) -> Result<AnyBoxPublic, CliError> {
    let (kind, bytes) = keyfile::read_key(
        path,
        command,
        &[
            KeyKind::Box256Public,
            KeyKind::Box384Public,
            KeyKind::Box512Public,
        ],
    )?;
    let key = match kind {
        KeyKind::Box256Public => {
            dstu_core::crypto_box::PublicKey::from_bytes(&key_array::<32>(&bytes))
                .map(AnyBoxPublic::L256)
        }
        KeyKind::Box384Public => {
            dstu_core::crypto_box384::PublicKey::from_bytes(&key_array::<48>(&bytes))
                .map(AnyBoxPublic::L384)
        }
        _ => dstu_core::crypto_box512::PublicKey::from_bytes(&key_array::<64>(&bytes))
            .map(AnyBoxPublic::L512),
    };
    key.ok_or(CliError::BoxKeyInvalid)
}

#[derive(Debug, PartialEq, Eq)]
pub struct BoxKeygenArgs {
    pub out_path: PathBuf,
}

/// Parses `box-keygen`'s flags (`--out`, required).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] or [`CliError::UnknownFlag`].
pub fn parse_box_keygen_args(args: &[String]) -> Result<BoxKeygenArgs, CliError> {
    let scanner = ArgScanner::scan(args, OUT_ONLY_FLAGS.values, OUT_ONLY_FLAGS.bools)?;
    Ok(BoxKeygenArgs {
        out_path: scanner.secret_key_path("--out")?,
    })
}

/// Runs `box-keygen256`: draws a fresh `crypto_box` (E256/1) secret key via rejection sampling
/// ([`dstu_core::crypto_box::SecretKey::generate`], `docs/TASKS.md` T-178) and writes its raw
/// 32-byte encoding to `--out`. A separate command from `keygen`/`sign-keygen` - a `crypto_box`
/// secret key is a third, incompatible key shape (D-47's "delete the knob": no `--type` flag
/// choosing between them).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written.
pub fn run_box256_keygen_command(args: &BoxKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_box::SecretKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Box256Secret, &key.to_bytes()[..]),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct BoxPubkeyArgs {
    pub key_path: PathBuf,
    /// A new file, or stdout for `--out -` (a public key line, T-260).
    pub out_path: Sink,
}

/// Parses `box-pubkey`'s flags (`--key`/`--out`, both required).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`] or [`CliError::UnknownFlag`].
pub fn parse_box_pubkey_args(args: &[String]) -> Result<BoxPubkeyArgs, CliError> {
    let scanner = ArgScanner::scan(args, PUBKEY_FLAGS.values, PUBKEY_FLAGS.bools)?;
    Ok(BoxPubkeyArgs {
        key_path: scanner.path("--key")?,
        out_path: scanner.output("--out")?,
    })
}

/// Runs `box-pubkey`: reads a `crypto_box` secret key of either curve from `--key`, derives its
/// public key (`SecretKey::public_key`), and writes the compressed (`x`-coordinate only, 32 or 64
/// bytes, see `crypto_box`'s own module doc) encoding to `--out` as a public-key line of the same
/// curve - the format `box-seal --key` expects (T-257).
///
/// # Errors
///
/// Returns [`CliError::Io`] or a key-file error for file problems, or
/// [`CliError::BoxKeyInvalid`] if `--key` isn't a valid `crypto_box` secret key.
pub fn run_box_pubkey_command(args: &BoxPubkeyArgs) -> Result<(), CliError> {
    let line = read_box_secret_key(&args.key_path, "box-pubkey")?.public_key_line();
    write_key_output(&args.out_path, &line)
}

#[derive(Debug, PartialEq, Eq)]
pub struct BoxSealArgs {
    pub key_path: PathBuf,
    pub in_path: Source,
    pub out_path: Sink,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `box-seal`'s flags (`--key`/`--in`/`--out` required, `--iterations` optional -
/// benchmarking only, same shape as [`parse_sign_args`]).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::InvalidIterations`], or [`CliError::UnknownFlag`].
pub fn parse_box_seal_args(args: &[String]) -> Result<BoxSealArgs, CliError> {
    let scanner = ArgScanner::scan(args, SIGN_FLAGS.values, SIGN_FLAGS.bools)?;
    let key_path = scanner.path("--key")?;
    let in_path = scanner.input("--in")?;
    let (out_path, force) = scanner.output_and_force()?;
    Ok(BoxSealArgs {
        key_path,
        in_path,
        out_path,
        iterations: scanner.iterations()?,
        force,
    })
}

/// Runs `box-seal`: reads a recipient public key of either curve from `--key` and encrypts `--in`
/// to it (`crypto_box` or `crypto_box512`, by the key's kind, T-257) as a format-v3 file (T-265,
/// D-239): the box prefix, then [`SECRETSTREAM_CHUNK_BYTES`]-sized records through
/// [`write_stream_records`] - memory-bounded like `encrypt`, whatever `--in`'s size.
///
/// `iterations > 1` is the D-34/T-179 benchmark path (`docs/PERFORMANCE.md`): `--in` is read whole
/// and sealed in memory that many times. Unlike `sign` (deterministic nonce, bit-identical every
/// call), each `seal` call draws fresh randomness internally (a new seed and ephemeral scalar), so
/// this measures real per-call throughput including that cost - not a cached-schedule shortcut to
/// avoid (D-80's concern doesn't apply here, there is no schedule to cache). Only the last
/// iteration's output is written to `--out`.
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--key`/`--in` can't be read or `--out` can't be written, a key-file
/// error if `--key` isn't a box public-key line, [`CliError::BoxKeyInvalid`] if its bytes aren't a
/// valid public key, or [`CliError::Random`] if the OS CSPRNG fails.
pub fn run_box_seal_command(args: &BoxSealArgs) -> Result<(), CliError> {
    let public = read_box_public_key(&args.key_path, "box-seal")?;
    args.out_path.check_against(&[("--key", &args.key_path)])?;
    if args.iterations > 1 {
        return run_box_seal_benchmark(&public, args);
    }
    args.out_path.precheck(&args.in_path, args.force)?;
    let mut input = args.in_path.open()?;
    let mut out = Output::create(&args.out_path, &args.in_path, args.force)?;
    let result = public.seal_stream().and_then(|(mut enc, prefix)| {
        out.write_all(&prefix)?;
        write_stream_records(&mut enc, &mut input, &args.in_path, &mut out)
    });
    // Closed before the rename: an in-place `--force` must not rename over an open `--in`.
    drop(input);
    out.finish(result)
}

/// `box-seal --iterations N`: `--in` sealed in memory N times, timed (see
/// [`run_box_seal_command`]).
#[allow(clippy::cast_precision_loss)] // human-readable ops/s diagnostic, not exact at any realistic count
fn run_box_seal_benchmark(public: &AnyBoxPublic, args: &BoxSealArgs) -> Result<(), CliError> {
    let mut out = Output::create(&args.out_path, &args.in_path, args.force)?;
    let message = args.in_path.read_all()?;

    let start = Instant::now();
    let mut sealed = public.seal(&message)?;
    for _ in 1..args.iterations {
        sealed = public.seal(&message)?;
    }
    let elapsed = start.elapsed();

    let written = out.write_all(&sealed);
    out.finish(written)?;
    report_iterations(args.iterations, elapsed);
    Ok(())
}

/// The `iterations=... ops_per_s=...` line the `--iterations` benchmark paths print.
#[allow(clippy::cast_precision_loss)] // human-readable ops/s diagnostic, not exact at any realistic count
fn report_iterations(iterations: u32, elapsed: std::time::Duration) {
    let per_op_ns = elapsed.as_nanos() / u128::from(iterations);
    let ops_per_s = if per_op_ns == 0 {
        0.0
    } else {
        1e9 / (per_op_ns as f64)
    };
    eprintln!(
        "iterations={iterations} total_ns={} per_op_ns={per_op_ns} ops_per_s={ops_per_s:.2}",
        elapsed.as_nanos(),
    );
}

#[derive(Debug, PartialEq, Eq)]
pub struct BoxOpenArgs {
    pub key_path: PathBuf,
    pub in_path: Source,
    pub out_path: Sink,
    pub iterations: u32,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `box-open`'s flags (`--key`/`--in`/`--out` required, `--iterations` optional -
/// benchmarking only, same shape as [`parse_verify_args`]).
///
/// # Errors
///
/// Returns [`CliError::MissingFlag`], [`CliError::InvalidIterations`], or [`CliError::UnknownFlag`].
pub fn parse_box_open_args(args: &[String]) -> Result<BoxOpenArgs, CliError> {
    let scanner = ArgScanner::scan(args, SIGN_FLAGS.values, SIGN_FLAGS.bools)?;
    let key_path = scanner.path("--key")?;
    let in_path = scanner.input("--in")?;
    let (out_path, force) = scanner.output_and_force()?;
    Ok(BoxOpenArgs {
        key_path,
        in_path,
        out_path,
        iterations: scanner.iterations()?,
        force,
    })
}

/// Runs `box-open`: reads a secret key of either curve from `--key` and decrypts `--in`
/// (`crypto_box` or `crypto_box512`, by the key's kind, T-257). `--in`'s first byte picks the
/// format (T-265, D-239): 3 is streamed through `open_stream` and [`decrypt_stream_records`] -
/// memory-bounded, each record written only once it verifies; anything else (2 included, a file
/// from uacrypt 0.4-0.6, T-310) is refused before the key is used.
///
/// `iterations > 1` is the D-34/T-179 benchmark path: `--in` (format 3) is read whole and `open`
/// is timed in a loop - deterministic given the same input, key/ciphertext parsed once outside it
/// (D-80's cached-schedule discipline).
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--key`/`--in` can't be read or `--out` can't be written, a key-file
/// error if `--key` isn't a box secret-key line, [`CliError::BoxKeyInvalid`] if its bytes aren't a
/// valid secret key, [`CliError::BoxOpenUnsupportedVersion`] for an unknown format byte,
/// [`CliError::BoxOpenTruncated`] if `--in` ends before the end of real `box-seal` output, or
/// [`CliError::BoxOpenFailed`] for any other authentication or format failure (including a file
/// sealed to the other curve). A file `--out` is left untouched on every error.
pub fn run_box_open_command(args: &BoxOpenArgs) -> Result<(), CliError> {
    let secret = read_box_secret_key(&args.key_path, "box-open")?;
    args.out_path.check_against(&[("--key", &args.key_path)])?;
    if args.iterations > 1 {
        return run_box_open_benchmark(&secret, args);
    }
    args.out_path.precheck(&args.in_path, args.force)?;
    let source = &args.in_path;
    let (mut raw, total) = source.open_sized()?;
    let mut prefix = vec![0u8; secret.open_stream_prefix_len()];
    let got = fill_chunk(&mut raw, &mut prefix[..1]).map_err(|e| source.io_error(&e))?;
    if got == 0 {
        return Err(CliError::BoxOpenTruncated(secret.curve_label()));
    }
    if prefix[0] != dstu_core::crypto_box::FORMAT_VERSION {
        return Err(CliError::BoxOpenUnsupportedVersion);
    }
    let got = fill_chunk(&mut raw, &mut prefix[1..]).map_err(|e| source.io_error(&e))?;
    if got < prefix.len() - 1 {
        return Err(CliError::BoxOpenTruncated(secret.curve_label()));
    }
    let mut dec = secret.open_stream(&prefix)?;

    let mut out = Output::create(&args.out_path, source, args.force)?;
    let mut input = progress::wrap(raw, total);
    let result = decrypt_stream_records(&mut dec, &mut input, source, &mut out)
        .map_err(|e| secret.stream_error(e));
    drop(input);
    out.finish(result)
}

/// `box-open --iterations N`: `open` timed N times over `--in` read whole (see
/// [`run_box_open_command`]).
fn run_box_open_benchmark(secret: &AnyBoxSecret, args: &BoxOpenArgs) -> Result<(), CliError> {
    let mut out = Output::create(&args.out_path, &args.in_path, args.force)?;
    let sealed = args.in_path.read_all()?;

    let start = Instant::now();
    let mut opened = secret.open(&sealed)?;
    for _ in 1..args.iterations {
        opened = secret.open(&sealed)?;
    }
    let elapsed = start.elapsed();

    let written = out.write_all(&opened);
    out.finish(written)?;
    report_iterations(args.iterations, elapsed);
    Ok(())
}

/// Runs `box-keygen384`: draws a fresh `crypto_box384` secret key
/// ([`dstu_core::crypto_box384::SecretKey::generate`], `docs/TASKS.md` T-297) and writes it to
/// `--out` as a typed key file - the `box-keygen512` shape at l(p)=384 (E384/1).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written.
pub fn run_box384_keygen_command(args: &BoxKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_box384::SecretKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Box384Secret, &key.to_bytes()[..]),
    )
}

/// Runs `box-keygen512`: draws a fresh `crypto_box512` secret key via rejection sampling
/// ([`dstu_core::crypto_box512::SecretKey::generate`], `docs/TASKS.md` T-193) and writes its raw
/// 64-byte encoding to `--out`. A separate command from `box-keygen` - `crypto_box512` keys are a
/// distinct, wider shape (E512/1 vs. E256/1), not the same key type at a different size (D-47's
/// "delete the knob": no `--curve` flag choosing between them).
///
/// # Errors
///
/// Returns [`CliError::Random`] if the OS CSPRNG fails, or [`CliError::Io`] if `--out` can't be
/// written.
pub fn run_box512_keygen_command(args: &BoxKeygenArgs) -> Result<(), CliError> {
    let key = dstu_core::crypto_box512::SecretKey::generate()
        .map_err(|e| CliError::Random(e.to_string()))?;
    write_new_key_file(
        &args.out_path,
        &keyfile::encode(KeyKind::Box512Secret, &key.to_bytes()[..]),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct StrumokArgs {
    pub variant: HashBits,
    pub key_path: PathBuf,
    pub iv_path: PathBuf,
    pub in_path: PathBuf,
    pub out_path: PathBuf,
    pub iterations: u32,
    pub raw_schedule: bool,
    /// Replace an existing output (T-258, D-214).
    pub force: bool,
}

/// Parses `strumok-crypt`'s flags (`--variant`/`--key`/`--iv`/`--in`/`--out` required,
/// `--iterations`/`--raw-schedule` optional).
///
/// # Errors
///
/// Same cases as [`parse_block_args`], plus `--iv` sharing `--key`'s missing-flag/IO handling.
pub fn parse_strumok_args(args: &[String]) -> Result<StrumokArgs, CliError> {
    let scanner = ArgScanner::scan(args, STRUMOK_FLAGS.values, STRUMOK_FLAGS.bools)?;
    Ok(StrumokArgs {
        variant: scanner.variant(HashBits::parse)?,
        key_path: scanner.path("--key")?,
        iv_path: scanner.path("--iv")?,
        in_path: scanner.path("--in")?,
        out_path: scanner.path("--out")?,
        iterations: scanner.iterations()?,
        raw_schedule: scanner.bool_flag("--raw-schedule"),
        force: scanner.bool_flag("--force"),
    })
}

/// Read/write chunk size for `strumok-crypt`'s real (`iterations <= 1`) path - same rationale and
/// size as `kupyna-digest`'s [`DIGEST_STREAM_CHUNK_BYTES`] (D-42): small enough that peak memory
/// stays bounded by this constant rather than `--in`'s size, large enough that per-syscall
/// overhead (now on *both* the read and the write side, unlike a hash which only reads) stays
/// negligible. `Strumok::apply_keystream`'s own chunk-invariance (`docs/TASKS.md` T-24) is exactly what
/// makes feeding it one chunk at a time - instead of the whole file - safe to begin with.
const STRUMOK_STREAM_CHUNK_BYTES: usize = 8 * 1024;

/// Temp file: same rationale and shape as [`run_secretstream_command`]'s: `--out` is written to a temp file next
/// to it first and only `std::fs::rename`d onto the real path once the whole stream succeeds. Found
/// necessary the hard way (not designed in up front): `strumok-crypt`'s old streaming path opened
/// `--out` via `File::create` (truncating it) before finishing reading `--in`, so `--in`==`--out`
/// ("encrypt this file in place") silently produced a 0-byte file - exit code 0, no error, real data
/// loss, caught only by an empirical `--in`==`--out` smoke-test probe (`docs/TASKS.md` T-200). This
/// also happens to fix a second, independent gap: an I/O error mid-stream used to leave a partially-
/// written `--out` behind, violating this project's own no-partial-output-on-failure standard (D-65)
/// that every other command already meets.
///
/// Streams `--in` to a temp file next to `--out` in fixed-size chunks (the `iterations <= 1`, real
/// usage path), then renames onto `args.out_path` only once the whole stream has succeeded -
/// removing the temp file instead on any error. Split out of [`run_strumok_command`] to keep that
/// function under clippy's line-count lint and to give this temp-file-then-rename discipline (the
/// same one [`run_secretstream_command`] already uses) one clear place to read.
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--in` can't be read or the temp/final `--out` path can't be
/// written/renamed.
fn run_strumok_stream(
    args: &StrumokArgs,
    key: &[u8],
    iv: &[u8],
    out: OutputFile,
    mut out_file: std::fs::File,
) -> Result<(), CliError> {
    use std::io::{Read, Write};

    macro_rules! stream_variant {
        ($cipher:ty, $key_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(key);
            let mut iv_arr = [0u8; 32];
            iv_arr.copy_from_slice(iv);

            let mut in_file = std::fs::File::open(&args.in_path).map_err(|e| CliError::Io {
                path: args.in_path.clone(),
                message: e.to_string(),
            })?;
            let mut cipher = <$cipher>::new(&key_arr, &iv_arr);
            let mut chunk = [0u8; STRUMOK_STREAM_CHUNK_BYTES];
            loop {
                let n = in_file.read(&mut chunk).map_err(|e| CliError::Io {
                    path: args.in_path.clone(),
                    message: e.to_string(),
                })?;
                if n == 0 {
                    break;
                }
                cipher.apply_keystream(&mut chunk[..n]);
                out_file.write_all(&chunk[..n]).map_err(|e| CliError::Io {
                    path: out.tmp_path().to_path_buf(),
                    message: e.to_string(),
                })?;
            }
        }};
    }

    match args.variant {
        HashBits::B256 => stream_variant!(Strumok256, 32),
        HashBits::B512 => stream_variant!(Strumok512, 64),
    }
    out.commit(out_file)
}

/// Runs `strumok-crypt`: applies the keystream to `--in` (arbitrary length).
///
/// `iterations <= 1` (real usage) streams `--in` to `--out` through [`STRUMOK_STREAM_CHUNK_BYTES`]-
/// sized chunks via [`run_strumok_stream`] - read, `apply_keystream` in place, write, discard - so
/// peak memory is bounded regardless of file size (D-42, same treatment as `kupyna-digest`/T-83).
/// `--raw-schedule` has no effect here: with exactly one iteration, constructing the cipher fresh
/// vs. once makes no observable difference, so this path always constructs it once.
///
/// `iterations > 1` is the D-34 benchmark path, unchanged: `--raw-schedule` re-initializes the
/// cipher (`Strumok*::new`) fresh before every iteration and re-applies it to a fresh copy of the
/// original buffer each time - this matches `benches/strumok.rs`'s own convention
/// (`Strumok256::new(...).apply_keystream(...)` inside every `b.iter`), so it's the number to
/// sanity-check against the in-process `criterion` figures. The default (no flag) initializes once
/// and applies the keystream `iterations` times continuing the same state (a real continuous
/// stream) - the cheaper, steady-state-throughput number. This path still reads the whole file
/// once up front (not streamed) - re-reading it from disk every iteration would reintroduce
/// disk-cache-dependent I/O noise into the timed MB/s figure, the same reasoning as
/// `kupyna-digest`'s benchmark path in D-42.
///
/// # Errors
///
/// Returns [`CliError::Io`] if `--key`/`--iv`/`--in` can't be read or `--out` can't be written, or
/// [`CliError::WrongLength`] if `--key`/`--iv` aren't the variant's expected length.
#[allow(clippy::cast_precision_loss)] // human-readable MB/s diagnostic, not exact at any realistic byte count
pub fn run_strumok_command(args: &StrumokArgs) -> Result<(), CliError> {
    let key_len = match args.variant {
        HashBits::B256 => 32,
        HashBits::B512 => 64,
    };
    let key = read_exact_file(&args.key_path, LengthOf::Key, key_len)?;
    let iv = read_exact_file(&args.iv_path, LengthOf::Iv, 32)?;
    check_outputs(
        &[("--out", &args.out_path)],
        &[("--key", &args.key_path), ("--iv", &args.iv_path)],
    )?;
    let (out, out_file) = OutputFile::create(&args.out_path, Some(&args.in_path), args.force)?;
    let iterations = args.iterations.max(1);

    if iterations <= 1 {
        return run_strumok_stream(args, &key, &iv, out, out_file);
    }

    let input = std::fs::read(&args.in_path).map_err(|e| CliError::Io {
        path: args.in_path.clone(),
        message: e.to_string(),
    })?;

    macro_rules! run_strumok_variant {
        ($cipher:ty, $key_len:literal) => {{
            let mut key_arr = [0u8; $key_len];
            key_arr.copy_from_slice(&key);
            let mut iv_arr = [0u8; 32];
            iv_arr.copy_from_slice(&iv);

            let start = Instant::now();
            let mut buf = input.clone();
            if args.raw_schedule {
                for _ in 0..iterations {
                    buf.copy_from_slice(&input);
                    <$cipher>::new(&key_arr, &iv_arr).apply_keystream(&mut buf);
                }
            } else {
                let mut cipher = <$cipher>::new(&key_arr, &iv_arr);
                for _ in 0..iterations {
                    cipher.apply_keystream(&mut buf);
                }
            }
            (buf, start.elapsed())
        }};
    }

    let (output, elapsed) = match args.variant {
        HashBits::B256 => run_strumok_variant!(Strumok256, 32),
        HashBits::B512 => run_strumok_variant!(Strumok512, 64),
    };

    out.write_all_and_commit(out_file, &output)?;

    if args.iterations > 1 {
        let per_op_ns = elapsed.as_nanos() / u128::from(args.iterations);
        let total_bytes = (input.len() as u128) * u128::from(args.iterations);
        let mb_per_s = if elapsed.as_nanos() == 0 {
            0.0
        } else {
            (total_bytes as f64) / (elapsed.as_secs_f64()) / 1e6
        };
        eprintln!(
            "iterations={} schedule={} total_ns={} per_op_ns={per_op_ns} mb_per_s={mb_per_s:.2}",
            args.iterations,
            if args.raw_schedule { "raw" } else { "cached" },
            elapsed.as_nanos(),
        );
    }

    Ok(())
}

/// `true` for `--help`/`-h` - checked against every token in a (sub)command's remaining args
/// (not just the first one), so `uacrypt hazmat kalyna-block encrypt --key k --help` still shows help
/// instead of failing on a missing `--in`/`--out`.
fn is_help_flag(s: &str) -> bool {
    s == "--help" || s == "-h"
}

/// `true` for `--version`/`-V` (the `-V` short form matches `cargo --version`'s own convention,
/// e.g. `cargo -V`). Only checked at the top level (`uacrypt --version`), unlike `is_help_flag` -
/// there is no per-subcommand version to report, every command ships as one binary.
/// The version byte `encrypt` and `box-seal` write first (`dstu_core`'s
/// `crypto_secretstream::FORMAT_VERSION` and `crypto_box`'s `FORMAT_VERSION`, D-202/D-208), printed
/// by `--version`. A const assert pins the first and a unit test checks a real sealed file for the
/// second, so it cannot silently drift from the library.
const CONTAINER_FORMAT_VERSION: u8 = 2;
const _: () = assert!(CONTAINER_FORMAT_VERSION == dstu_core::crypto_secretstream::FORMAT_VERSION);

fn is_version_flag(s: &str) -> bool {
    s == "--version" || s == "-V"
}

const TOP_LEVEL_HELP: &str = "\
uacrypt - a CLI over dstu-core: Ukrainian DSTU cryptography (Kalyna, Kupyna, Strumok, DSTU 4145, DSTU 9041).

Pre-release, not independently audited - see docs/SECURITY.md in the project repository for the
threat model.

USAGE:
    uacrypt <command> [flags]
    uacrypt <command> --help    show that command's flags and an example invocation
    uacrypt help [<command>]    the same, or this overview
    uacrypt --version           print the version and the container format version, then exit

EVERYDAY COMMANDS:
    keygen          Generate a fresh random key for `encrypt`/`decrypt`.
    encrypt         Encrypt a file of any size with a `keygen` key or a passphrase (authenticated,
                    streamed).
    decrypt         Decrypt a file produced by `encrypt` (asks for the passphrase if it needs one).
    hash            Print a file's Kupyna-256 digest, or --check a list of them.
    sign-keygen     Generate a fresh signing key (DSTU 4145, m=257; not a KEP).
    sign-keygen431  Generate a signing key on the larger m=431 curve (about 192-bit; Diia tools
                    do not verify it).
    sign-keygen163  Generate a legacy m=163 signing key (about 80-bit security, not recommended).
    sign-pubkey     Derive the matching verifying key from a signing key, for `verify`.
    sign            Sign a file of any size with a signing key.
    verify          Check a `sign` signature against a verifying key.
    box-keygen      Generate a fresh crypto_box secret key (DSTU 9041, l(p)=384).
    box-keygen256   Generate a crypto_box secret key on the smaller l(p)=256 curve (about 128-bit).
    box-keygen384   The same as box-keygen (DSTU 9041, l(p)=384).
    box-keygen512   Generate a fresh crypto_box secret key (DSTU 9041, l(p)=512).
    box-pubkey      Derive the matching public key from a secret key, for `box-seal`.
    box-seal        Encrypt a file to a recipient's public key (DSTU 9041, hybrid via KDF).
    box-open        Decrypt a file produced by `box-seal`.
    key-import      Convert a raw key file from uacrypt 0.4 or older into a typed key file.

LOW-LEVEL PRIMITIVES (benchmarking and interop with other DSTU implementations):
    hazmat          Raw Kalyna modes, Kupyna and Strumok with no misuse protection - `uacrypt
                    hazmat` lists them. Not for protecting files: use the commands above.

SHELL INTEGRATION:
    completions     Print a tab-completion script for bash, zsh, fish or PowerShell.
    man             Print the uacrypt(1) manual page.

FILE FORMATS (byte layouts, with field sizes in bytes: see docs/CLI.md 'File formats'):
    encrypt         version (1) || header (32), then records:
                    chunk tag (1) || length (4, LE) || ciphertext || auth tag (16)
    encrypt with a passphrase
                    0x50 || 0x01 || 0x01 || Argon2id m KiB (4, LE) || t (4, LE) || p (1)
                    || salt (16), then the same stream as above
    box-seal        version (1, = 3) || KEM ciphertext (128 / 176 / 256 by curve), then the
                    `encrypt` stream above (its own version, header, records)
    key files       one text line `<kind>:<key hex>:<check hex>`, see docs/CLI.md 'Key files';
                    the `hazmat` commands take raw key bytes instead
    `hazmat kalyna-gcm`/`kalyna-gmac` write raw ciphertext/tag files with no container and no
    format version, so use `encrypt` or `box-seal` for files.

The curve is chosen once, by the keygen command; every other command reads it from the key.

An existing output file is never replaced unless you pass --force; a failed command leaves no
output file behind. Key files (secret or public) are never replaced at all - there is no --force for
them, and another command's --force does not replace an existing key file either.

STDIN AND STDOUT:
    `--in -` reads stdin (encrypt, decrypt, hash, sign, verify, box-seal, box-open; also
    `hash --check -`); `--out -`
    writes stdout (the same commands but hash and verify, plus the public keys of sign-pubkey,
    box-pubkey and key-import). Binary output is refused when stdout is a terminal; secret keys
    are never written to stdout, and --key never reads stdin. For a file named `-`, write ./-.
    `decrypt --out -` prints each chunk once it is verified: if it then fails, it says the output
    is INCOMPLETE and exits non-zero - check the exit status (in a pipeline: set -o pipefail).

PROGRESS:
    encrypt, decrypt, hash, sign and verify show a progress line on stderr when stderr is a
    terminal and --in is 64 MiB or more (for stdin: once 64 MiB have been read). It is erased
    before the result is printed; with stderr redirected or piped nothing is printed.

EXIT STATUS:
    0   success
    1   the input was checked and rejected (authentication failed, bad signature, malformed data,
        a `hash --check` mismatch)
    2   usage error (unknown command or flag, a flag missing, repeated or without a value)
    3   a file or key could not be used (missing, unreadable, wrong size, already exists)

Run `uacrypt <command> --help` for that command's flags and an example.
";

const KEYGEN_HELP: &str = "\
uacrypt keygen - generate a fresh random key for `encrypt`/`decrypt`.

Draws from the OS CSPRNG (dstu_core::randombytes, via crypto_secretstream::Key::generate) and
writes it to --out as a typed key file: one text line that names its kind, so no other command
mistakes it for its own kind of key (docs/CLI.md 'Key files'). Refuses to overwrite
--out if it already exists (so a repeated run cannot destroy a key); delete the old file first if
you really want a new key. Every `*-keygen` command behaves the same way, and writes the key
owner-only (mode 0600 on Unix, a current-user-only ACL on Windows).

USAGE:
    uacrypt keygen --out <path>

FLAGS:
    --out <path>    where to write the key (a file - a secret key is never written to stdout)

EXAMPLE:
    uacrypt keygen --out key.bin
";

const ENCRYPT_HELP: &str = "\
uacrypt encrypt - encrypt a file of any size with a `keygen` key or a passphrase.

Streamed in bounded memory chunks (no whole-file buffering) and authenticated: `decrypt` detects
any tampering with the output rather than silently returning wrong plaintext. Built on
dstu_core::crypto_secretstream; a passphrase is turned into the key with Argon2id
(dstu_core::crypto_pwhash, 256 MiB of memory and about a second, on purpose - it makes guessing
passphrases slow).

OUTPUT FORMAT:
    version (1, currently 2) || header (32) || records, each: chunk tag (1) || ciphertext
    length (4, little-endian) || ciphertext || auth tag (16). Plaintext is split into 8192-byte
    chunks: every record but the last is exactly 8192 bytes, and the last is tagged final, so a
    truncated file is rejected. With a passphrase, 28 bytes come first: 0x50 0x01 0x01, the
    Argon2id costs and a random salt. See docs/CLI.md 'File formats'.

USAGE:
    uacrypt encrypt --key <path> --in <path> --out <path> [--force]
    uacrypt encrypt --passphrase --in <path> --out <path> [--force]
    uacrypt encrypt --passphrase-file <path> --in <path> --out <path> [--force]

FLAGS:
    --key <path>              a key file made by `uacrypt keygen`
    --passphrase              ask for a passphrase on the terminal, twice, without echo
    --passphrase-file <path>  read the passphrase from the first line of a file (for scripts)
    --in <path>               file to encrypt, or - for stdin
    --out <path>              where to write the encrypted output, or - for stdout (not a terminal)
    --force                   replace --out if it already exists (without it: refused; never a
                              key file)

EXAMPLE:
    uacrypt encrypt --key key.bin --in report.pdf --out report.pdf.enc
    uacrypt encrypt --passphrase --in report.pdf --out report.pdf.enc
    tar c docs | uacrypt encrypt --key key.bin --in - --out docs.tar.enc

Notes:
    - Give exactly one of --key, --passphrase, --passphrase-file.
    - Make a key with `uacrypt keygen --out key.bin`; a raw key file from uacrypt 0.4 or older
      can be converted with `uacrypt key-import --kind symmetric`.
    - A passphrase is used byte for byte as UTF-8: spaces count, and a letter typed as a different
      Unicode form (e.g. a precomposed vs a decomposed й) is a different passphrase. A passphrase
      file may end with one newline and may start with a UTF-8 BOM; both are dropped, nothing else.
    - The terminal prompt needs stderr to be a terminal. In Git Bash's mintty window use
      `winpty uacrypt ...` or --passphrase-file.
    - --in and --out may be the same path (encrypts in place) with --force; --out is only
      replaced after the whole file is written, so a failure never leaves a partial --out file.
";

const DECRYPT_HELP: &str = "\
uacrypt decrypt - decrypt a file produced by `encrypt`, using the same key or passphrase.

Streamed in bounded memory chunks and authenticated: a wrong key or passphrase, or a
tampered/truncated file, is rejected with an error before anything is written to an --out file,
rather than producing wrong plaintext. Whether --in needs a key or a passphrase is read from its
first byte; for a passphrase file without --passphrase-file, the terminal is asked once.

USAGE:
    uacrypt decrypt --key <path> --in <path> --out <path> [--force]
    uacrypt decrypt [--passphrase-file <path>] --in <path> --out <path> [--force]

FLAGS:
    --key <path>              the same key file used for `encrypt`
    --passphrase-file <path>  read the passphrase from the first line of a file (for scripts)
    --in <path>               the encrypted file (must be real `encrypt` output), or - for stdin
    --out <path>              where to write the decrypted output, or - for stdout (not a terminal)
    --force                   replace --out if it already exists (without it: refused; never a
                              key file)

EXAMPLE:
    uacrypt decrypt --key key.bin --in report.pdf.enc --out report.pdf
    uacrypt decrypt --in report.pdf.enc --out report.pdf        (asks for the passphrase)
    uacrypt decrypt --key key.bin --in docs.tar.enc --out - | tar x

With --out - each chunk is printed once its tag verifies, so a file cut short or tampered with
halfway prints its verified start, then an error saying the output is INCOMPLETE, and exits 1.
Check the exit status (in a shell pipeline: set -o pipefail) before trusting what was printed.

Notes:
    - --in and --out may be the same path (decrypts in place) with --force.
    - Fails loudly (no --out file written) on a wrong key, a wrong/tampered file, or a file
      produced by an older uacrypt version - the on-disk format is not yet stable pre-1.0.
";

const HASH_HELP: &str = "\
uacrypt hash - print a file's Kupyna-256 digest, or check a list of them (like sha256sum).

Fixed to Kupyna-256 (no --variant knob) - for the other Kupyna variant, a binary digest file or
benchmarking, see `kupyna-digest --help`. Streams each file from disk in bounded chunks, so file
size is not a memory concern.

USAGE:
    uacrypt hash --in <path>
    uacrypt hash --check <file>

FLAGS:
    --in <path>      file to hash, or - for stdin; prints `<64 hex digits>  <path>` to stdout
    --check <file>   read such lines (- for stdin) and hash each listed file; prints
                     `<path>: OK` or `<path>: FAILED` and exits 1 if any file does not match
                     or cannot be read

EXAMPLE:
    uacrypt hash --in report.pdf > report.pdf.kupyna256
    uacrypt hash --check report.pdf.kupyna256

Notes:
    - The check file is validated whole before anything is hashed: every line must be exactly
      `<64 hex digits><two spaces><path>` (CRLF and upper-case hex are accepted), at most 16 MiB.
    - Relative paths in the check file are resolved against the current directory, not the check
      file's directory - run --check from where you ran `hash`.
    - The digests are Kupyna-256, not SHA-256: a `sha256sum` file checks as FAILED on every line.
    - Windows PowerShell 5.1's `>` writes UTF-16 and garbles non-ASCII paths; use PowerShell 7,
      cmd or `cmd /c \"uacrypt hash --in <file> > <list>\"`. A UTF-8 BOM is accepted.
    - A path that is not UTF-8 or contains a control character (a newline, a terminal escape) is
      refused: it could not be read back as one line.
    - `--in -` prints `-` as the path. A `-` line in a check file is never read from stdin: it
      is reported as FAILED; write ./- for a file named `-`.
";

const SIGN_KEYGEN_HELP: &str = "\
uacrypt sign-keygen - generate a fresh signing key for `sign` (DSTU 4145, m=257).

Draws from the OS CSPRNG via rejection sampling against the DSTU 4145 curve order (never a modulo
reduction, which would bias the result) and writes it to --out as a typed key file
(docs/CLI.md 'Key files'). A separate command from `keygen` - a signing key and an `encrypt`/`decrypt` key
are different, incompatible things, not two settings of the same command. m=257 is the curve
qualified signatures use, but keys and signatures have uacrypt's own format. The curve is recorded
in the key: `sign-pubkey`, `sign` and `verify` read it from there.

This is not a qualified electronic signature (KEP, from Diia or a trust service provider) and does
not replace one for state bodies. KEP keys (Key-6.dat, .jks, .pfx) cannot be used here.

USAGE:
    uacrypt sign-keygen --out <path>

FLAGS:
    --out <path>    where to write the signing key

EXAMPLE:
    uacrypt sign-keygen --out signing.key

Notes:
    - Keep this file secret - anyone who has it can sign as you.
    - Derive the matching public verifying key with `uacrypt sign-pubkey`.
    - `sign-keygen257` is an older name for this command and does the same.
    - In uacrypt 0.8.2 and earlier, this command made an m=163 key; `sign-keygen163` does now.
";

const SIGN_PUBKEY_HELP: &str = "\
uacrypt sign-pubkey - derive the matching verifying key from a signing key.

Reads --key (a `sign-keygen`, `sign-keygen431` or `sign-keygen163` output) and writes the matching verifying key,
of the same curve, to --out as a typed key file - safe to share, unlike the signing key. An m=163
key works, with a warning on stderr.
Never replaces an existing --out, which could be the secret key itself.

USAGE:
    uacrypt sign-pubkey --key <path> --out <path>

FLAGS:
    --key <path>    a signing key (from `uacrypt sign-keygen`, `sign-keygen431` or `sign-keygen163`)
    --out <path>    where to write the verifying key, or - to print it

EXAMPLE:
    uacrypt sign-pubkey --key signing.key --out verifying.key
";

const SIGN_HELP: &str = "\
uacrypt sign - sign a file of any size with a signing key (DSTU 4145).

Hashes --in in bounded memory chunks (Kupyna-256; Kupyna-384 for an m=431 key), then signs the
digest (deterministic nonce - no RNG involved in signing itself, only in `sign-keygen`). The curve
is the key's: writes a 66-byte signature to --out for an m=257 key, 108 bytes for an m=431 key,
42 bytes for an m=163 key (with a warning: m=163 is not recommended).

This is not a qualified electronic signature (KEP, from Diia or a trust service provider) and does
not replace one for state bodies. KEP keys (Key-6.dat, .jks, .pfx) cannot be used here.

USAGE:
    uacrypt sign --key <path> --in <path> --out <path> [--force]

FLAGS:
    --key <path>        a signing key (from `uacrypt sign-keygen`, `sign-keygen431` or
                        `sign-keygen163`)
    --in <path>         file to sign, or - for stdin
    --out <path>        where to write the signature, or - for stdout (not a terminal)
    --force             replace --out if it already exists (without it: refused; never a key file)

EXAMPLE:
    uacrypt sign --key signing.key --in report.pdf --out report.pdf.sig
";

const VERIFY_HELP: &str = "\
uacrypt verify - check a `sign` signature against a verifying key (DSTU 4145).

Hashes --in the same way `sign` did, then checks --sig against --key (a `sign-pubkey` output, of
any curve). The key file names its curve, so you never need to tell `verify` which one; a key of any other kind is refused by name. Prints `Signature OK (DSTU 4145, m=...)` to stderr and exits 0 on a
valid signature; exits with an error
(nothing written) if the message, signature, or key do not match - a tampered file or a wrong key
is detected, not silently accepted. An m=163 key works, with a warning on stderr.

Checks only signatures made by `uacrypt sign`, not a KEP signature (.p7s, .asice).

USAGE:
    uacrypt verify --key <path> --in <path> --sig <path>

FLAGS:
    --key <path>        a verifying key (from `uacrypt sign-pubkey`)
    --in <path>         the file that was signed, or - for stdin
    --sig <path>        the signature (from `uacrypt sign`, made with the matching signing key)

EXAMPLE:
    uacrypt verify --key verifying.key --in report.pdf --sig report.pdf.sig
";

const SIGN_KEYGEN257_HELP: &str = "\
uacrypt sign-keygen257 - an older name for `sign-keygen` (DSTU 4145, m=257).

Does exactly what `sign-keygen` does: writes a fresh m=257 signing key to --out. Kept so scripts
written for uacrypt 0.8.2 and earlier, when the plain `sign-keygen` made an m=163 key, keep working.

USAGE:
    uacrypt sign-keygen257 --out <path>

FLAGS:
    --out <path>    where to write the signing key

EXAMPLE:
    uacrypt sign-keygen257 --out signing.key

Notes:
    - Keep this file secret - anyone who has it can sign as you.
    - Derive the matching public verifying key with `uacrypt sign-pubkey`.
";

const SIGN_KEYGEN431_HELP: &str = "\
uacrypt sign-keygen431 - generate a signing key on the larger m=431 curve (DSTU 4145).

Same shape as `sign-keygen`, over DSTU 4145's m=431 curve instead of m=257. With its Kupyna-384
digest a signature is about 192-bit (the level of P-384 with SHA-384), against about 128-bit for
m=257. Use it for your own systems: Diia and other tools built for Ukrainian qualified signatures
use m=257 and will not verify an m=431 signature. `sign-pubkey`, `sign` and `verify` read the
curve from the key; a signature is 108 bytes.

USAGE:
    uacrypt sign-keygen431 --out <path>

FLAGS:
    --out <path>    where to write the signing key

EXAMPLE:
    uacrypt sign-keygen431 --out signing431.key

Notes:
    - Keep this file secret - anyone who has it can sign as you.
    - Derive the matching public verifying key with `uacrypt sign-pubkey`.
";

const SIGN_KEYGEN163_HELP: &str = "\
uacrypt sign-keygen163 - generate a legacy m=163 signing key (DSTU 4145, not recommended).

m=163 gives only about 80-bit security, below what is considered safe for new keys. Use
`sign-keygen` (m=257) unless you must interoperate with a system that accepts only m=163.
Generating an m=163 key, or signing, verifying or deriving its verifying key with one, prints a
warning to stderr (`key-import` only converts, and stays silent).

USAGE:
    uacrypt sign-keygen163 --out <path>

FLAGS:
    --out <path>    where to write the signing key

EXAMPLE:
    uacrypt sign-keygen163 --out signing163.key

Notes:
    - Keep this file secret - anyone who has it can sign as you.
    - Derive the matching public verifying key with `uacrypt sign-pubkey`.
";

const BOX_KEYGEN_HELP: &str = "\
uacrypt box-keygen - generate a fresh crypto_box secret key for `box-open`.

Draws from the OS CSPRNG via rejection sampling against the DSTU 9041 curve order and
writes it to --out as a typed key file (docs/CLI.md 'Key files'). A separate command from `keygen`/
`sign-keygen` - a crypto_box key is a third, incompatible key shape. This is the l(p)=384 curve
(E384/1, about 192-bit security, the level NSA's CNSA suite asks of P-384); `box-keygen256` makes
the smaller l(p)=256 key, `box-keygen512` an l(p)=512 one, and every other box command reads the
curve from the key.

USAGE:
    uacrypt box-keygen --out <path>

FLAGS:
    --out <path>    where to write the secret key

EXAMPLE:
    uacrypt box-keygen --out box.key

Notes:
    - Keep this file secret - anyone who has it can decrypt messages sealed to it.
    - Derive the matching public key with `uacrypt box-pubkey`.
";

const BOX_PUBKEY_HELP: &str = "\
uacrypt box-pubkey - derive the matching public key from a crypto_box secret key.

Reads --key (a `box-keygen`, `box-keygen384` or `box-keygen512` output) and writes the matching public key, of the
same curve, that `box-seal` needs to --out as a typed key file - safe to share, unlike the secret
key itself.
Never replaces an existing --out, which could be the secret key itself.

USAGE:
    uacrypt box-pubkey --key <path> --out <path>

FLAGS:
    --key <path>    a crypto_box secret key (from `uacrypt box-keygen`, `box-keygen384` or
                    `box-keygen512`)
    --out <path>    where to write the public key, or - to print it

EXAMPLE:
    uacrypt box-pubkey --key box.key --out box.pub
";

const BOX_SEAL_HELP: &str = "\
uacrypt box-seal - encrypt a file to a recipient's public key (DSTU 9041, hybrid via KDF).

Unlike `encrypt` (which needs a shared symmetric key both sides already have), box-seal only needs
the recipient's public key - anyone can seal a message only the matching secret key can open. Wraps
a fresh random seed asymmetrically (dstu_core::crypto_box, crypto_box384 or crypto_box512, whichever
curve --key is), derives a symmetric key from it, and encrypts --in with that key.

Streamed in bounded memory chunks like `encrypt`, whatever --in's size.

OUTPUT FORMAT:
    version (1, currently 3) || KEM ciphertext (128 for an l(p)=256 key, 176 for l(p)=384, 256
    for l(p)=512) || the `encrypt` stream format (version, header, then 21 bytes of framing per
    started 8 KiB of --in) - 183, 231 or 311 bytes for an --in under 8 KiB.
    See docs/CLI.md 'File formats'.

USAGE:
    uacrypt box-seal --key <path> --in <path> --out <path> [--force]

FLAGS:
    --key <path>        the recipient's public key (from `uacrypt box-pubkey`, any curve size)
    --in <path>         file to encrypt, or - for stdin
    --out <path>        where to write the sealed output, or - for stdout (not a terminal)
    --force             replace --out if it already exists (without it: refused; never a key file)

EXAMPLE:
    uacrypt box-seal --key recipient.pub --in message.txt --out message.txt.box
";

const BOX_OPEN_HELP: &str = "\
uacrypt box-open - decrypt a file produced by `box-seal`, using the matching secret key.

Streamed in bounded memory chunks and authenticated: a wrong key (including one of the other
curve) or a tampered/truncated file is rejected with an error before anything is written to an
--out file, rather than producing wrong plaintext. Files sealed by uacrypt 0.4-0.6 are refused as
an unsupported version; uacrypt 0.7.x opens them.

USAGE:
    uacrypt box-open --key <path> --in <path> --out <path> [--force]

FLAGS:
    --key <path>        the recipient's secret key (from `uacrypt box-keygen`, `box-keygen384` or
                        `box-keygen512`)
    --in <path>         the sealed file (must be real `box-seal` output), or - for stdin
    --out <path>        where to write the decrypted output, or - for stdout (not a terminal)
    --force             replace --out if it already exists (without it: refused; never a key file)

EXAMPLE:
    uacrypt box-open --key box.key --in message.txt.box --out message.txt
";

const KEY_IMPORT_HELP: &str = "\
uacrypt key-import - convert a raw key file from uacrypt 0.4 or older into a typed key file.

uacrypt 0.5 key files are one text line that names the key's kind (see docs/CLI.md 'Key files'),
so a key of the wrong kind is rejected by name. Older versions wrote raw bytes; this converts one
such file. --kind says what the raw file is - the only place you ever type a key's kind - and the
bytes are checked exactly as the commands that use them will check them. A raw verifying key
must carry the curve byte `sign-pubkey`/`sign-pubkey257` wrote. Prints the new file's check value
to stderr, and for a secret key its public key's check value too, so you can compare it with a
public key you already shared. Like every keygen, it never overwrites an existing file.

USAGE:
    uacrypt key-import --kind <kind> --in <path> --out <path>

FLAGS:
    --kind <kind>   symmetric (a `keygen` key), sign163-secret, sign163-public, sign257-secret,
                    sign257-public, box256-secret, box256-public, box384-secret, box384-public,
                    box512-secret, box512-public (m=431 keys never had a raw format)
    --in <path>     the raw key file
    --out <path>    where to write the typed key file; - prints a public key (never a secret one)

EXAMPLE:
    uacrypt key-import --kind box256-secret --in box.key --out box.key.txt
";

const BOX_KEYGEN256_HELP: &str = "\
uacrypt box-keygen256 - generate a fresh crypto_box secret key over DSTU 9041's l(p)=256 curve.

Same shape as `box-keygen`, over the smaller l(p)=256 curve (E256/1, about 128-bit security)
instead of l(p)=384. What `box-keygen` made before 0.10.0. The curve is chosen here, once, and
recorded in the key: `box-pubkey`, `box-seal` and `box-open` read it from there.

USAGE:
    uacrypt box-keygen256 --out <path>

FLAGS:
    --out <path>    where to write the secret key

EXAMPLE:
    uacrypt box-keygen256 --out box256.key

Notes:
    - Keep this file secret - anyone who has it can decrypt messages sealed to it.
    - Derive the matching public key with `uacrypt box-pubkey`.
";

const BOX_KEYGEN384_HELP: &str = "\
uacrypt box-keygen384 - generate a fresh crypto_box secret key over DSTU 9041's l(p)=384 curve.

The same as `box-keygen`, which makes this l(p)=384 (E384/1) key since 0.10.0. The curve is
chosen here, once, and recorded in the key: `box-pubkey`, `box-seal` and `box-open` read it from
there. Draws from the OS CSPRNG via rejection sampling and writes it to --out as a typed key file.

USAGE:
    uacrypt box-keygen384 --out <path>

FLAGS:
    --out <path>    where to write the secret key

EXAMPLE:
    uacrypt box-keygen384 --out box384.key

Notes:
    - Keep this file secret - anyone who has it can decrypt messages sealed to it.
    - Derive the matching public key with `uacrypt box-pubkey`.
";

const BOX_KEYGEN512_HELP: &str = "\
uacrypt box-keygen512 - generate a fresh crypto_box secret key over DSTU 9041's l(p)=512 curve.

Same shape as `box-keygen`, over DSTU 9041's l(p)=512 curve (E512/1) instead of l(p)=256. The
curve is chosen here, once, and recorded in the key: `box-pubkey`, `box-seal` and `box-open` read
it from there. Draws from the OS CSPRNG via rejection sampling and writes it to --out as a typed
key file.

USAGE:
    uacrypt box-keygen512 --out <path>

FLAGS:
    --out <path>    where to write the secret key

EXAMPLE:
    uacrypt box-keygen512 --out box512.key

Notes:
    - Keep this file secret - anyone who has it can decrypt messages sealed to it.
    - Derive the matching public key with `uacrypt box-pubkey`.
";

const KALYNA_BLOCK_HELP: &str = "\
uacrypt hazmat kalyna-block - encrypt or decrypt exactly one Kalyna block, no mode of operation.

Low-level: this is a single block-cipher call, not a file-encryption tool - it does not chain
multiple blocks or add padding. For encrypting a whole file, use `encrypt`/`decrypt` instead.

USAGE:
    uacrypt hazmat kalyna-block encrypt --variant <v> --key <path> --in <path> --out <path> [--force]
    uacrypt hazmat kalyna-block decrypt --variant <v> --key <path> --in <path> --out <path> [--force]

FLAGS:
    --variant <v>      one of 128-128, 128-256, 256-256, 256-512, 512-512 (block/key size in bits)
    --key <path>       key file - must be exactly the variant's key length
    --in <path>        input file - must be exactly one block (the variant's block length)
    --out <path>       where to write the one-block result
    --force            replace --out if it already exists (without it: refused; never a key file)
    --iterations <n>   (benchmarking only) repeat the operation n times, print timing to stderr
    --raw-schedule     (benchmarking only) re-expand the key schedule on every iteration

EXAMPLE:
    uacrypt hazmat kalyna-block encrypt --variant 128-128 --key key.bin --in block.bin --out block.enc
";

const KALYNA_CCM_HELP: &str = "\
uacrypt hazmat kalyna-ccm - Kalyna-CCM authenticated encryption (DSTU 7624:2014 §13, docs/DECISIONS.md D-205).

Messages and AAD are capped at 255 bytes each (see hazmat::kalyna_ccm docs) - for larger files use
`encrypt`/`decrypt` instead, which have no such cap.

USAGE:
    uacrypt hazmat kalyna-ccm encrypt --variant <v> --key <path> --nonce <path> --in <path> --out <path> --tag <path> [--aad <path>] [--force]
    uacrypt hazmat kalyna-ccm decrypt --variant <v> --key <path> --nonce <path> --in <path> --out <path> --tag <path> [--aad <path>] [--force]

FLAGS:
    --variant <v>    one of 128-128, 128-256, 256-256, 256-512, 512-512
    --key <path>     key file - must be exactly the variant's key length
    --nonce <path>   encrypt: OUTPUT, a fresh random nonce is generated and written here.
                     decrypt: INPUT, must be the nonce file `encrypt` produced.
    --aad <path>     optional - additional authenticated data (not encrypted, but tamper-checked)
    --in <path>      plaintext (encrypt) or ciphertext (decrypt), 1 to 255 bytes
    --out <path>     ciphertext (encrypt) or plaintext (decrypt)
    --tag <path>     encrypt: OUTPUT auth tag. decrypt: INPUT, must be encrypt's tag.
    --force          replace existing output files instead of refusing (never a key file)
    --iterations <n> (benchmarking only) repeat the operation n times, print timing to stderr

EXAMPLE:
    uacrypt hazmat kalyna-ccm encrypt --variant 128-256 --key key.bin --nonce nonce.bin --in msg.bin \\
        --out msg.enc --tag tag.bin
";

const KALYNA_GCM_HELP: &str = "\
uacrypt hazmat kalyna-gcm - Kalyna-GCM authenticated encryption (DSTU 7624:2014 §12, docs/DECISIONS.md D-204).

Benchmarking/interop tool (docs/DECISIONS.md D-31/D-71), same shape as `kalyna-ccm` but with no
message-length cap - for everyday use, `encrypt`/`decrypt` (crypto_secretstream) are simpler and
already stream to disk.

WARNING:
    The output is a raw ciphertext file plus separate nonce/tag files, with no container and no
    format version, and the tag does not cover the nonce (docs/DECISIONS.md D-63). An empty --in
    with no --aad is rejected (D-207). For files, use `encrypt` or `box-seal`.

USAGE:
    uacrypt hazmat kalyna-gcm encrypt --variant <v> --key <path> --nonce <path> --in <path> --out <path> --tag <path> [--aad <path>] [--iterations <n>] [--force]
    uacrypt hazmat kalyna-gcm decrypt --variant <v> --key <path> --nonce <path> --in <path> --out <path> --tag <path> [--aad <path>] [--iterations <n>] [--force]

FLAGS:
    --variant <v>    one of 128-128, 128-256, 256-256, 256-512, 512-512
    --key <path>     key file - must be exactly the variant's key length
    --nonce <path>   encrypt: OUTPUT, a fresh random nonce is generated and written here.
                     decrypt: INPUT, must be the nonce file `encrypt` produced.
    --aad <path>     optional - additional authenticated data (not encrypted, but tamper-checked)
    --in <path>      plaintext (encrypt) or ciphertext (decrypt), any length
    --out <path>     ciphertext (encrypt) or plaintext (decrypt)
    --tag <path>     encrypt: OUTPUT auth tag (full block length). decrypt: INPUT, must be encrypt's tag.
    --force          replace existing output files instead of refusing (never a key file)
    --iterations <n> (benchmarking only) repeat the operation n times, print timing to stderr

EXAMPLE:
    uacrypt hazmat kalyna-gcm encrypt --variant 128-256 --key key.bin --nonce nonce.bin --in msg.bin \\
        --out msg.enc --tag tag.bin
";

const KALYNA_GMAC_HELP: &str = "\
uacrypt hazmat kalyna-gmac - Kalyna-GMAC message authentication, for benchmarking/interop (docs/DECISIONS.md D-31/D-71).

Computes or verifies a full-block-length tag over a message - no encryption, no nonce (unlike
kalyna-gcm, hazmat::kalyna_gmac takes none). Do not reuse this key for any encryption mode.

WARNING:
    A MAC proves only that someone holding the key produced the tag. An empty --in is rejected
    (docs/DECISIONS.md D-207). Use `sign` to prove who wrote a file.

USAGE:
    uacrypt hazmat kalyna-gmac compute --variant <v> --key <path> --in <path> --out <path> [--iterations <n>] [--force]
    uacrypt hazmat kalyna-gmac verify --variant <v> --key <path> --in <path> --tag <path> [--iterations <n>]

FLAGS:
    --variant <v>    one of 128-128, 128-256, 256-256, 256-512, 512-512
    --key <path>     key file - must be exactly the variant's key length
    --in <path>      message to authenticate (must not be empty, D-206)
    --out <path>     compute: OUTPUT, where to write the tag (full block length)
    --tag <path>     verify: INPUT, the tag to check against
    --force          replace --out if it already exists (without it: refused; never a key file)
    --iterations <n> (benchmarking only) repeat the operation n times, print timing to stderr

EXAMPLE:
    uacrypt hazmat kalyna-gmac compute --variant 128-128 --key key.bin --in msg.bin --out tag.bin
";

const KALYNA_KW_HELP: &str = "\
uacrypt hazmat kalyna-kw - Kalyna key wrap/unwrap, for benchmarking/interop (docs/DECISIONS.md D-31/D-71).

Wraps block-aligned key material (1..=20 blocks) into a blob one block longer, with a checksum
block for tamper-evidence - not a general-purpose cipher, see hazmat::kalyna_kw docs.

USAGE:
    uacrypt hazmat kalyna-kw wrap --variant <v> --key <path> --in <path> --out <path> [--iterations <n>] [--force]
    uacrypt hazmat kalyna-kw unwrap --variant <v> --key <path> --in <path> --out <path> [--iterations <n>] [--force]

FLAGS:
    --variant <v>    one of 128-128, 128-256, 256-256, 256-512, 512-512
    --key <path>     key file - must be exactly the variant's key length
    --in <path>      key material to wrap (block-aligned) or a wrapped blob to unwrap
    --out <path>     wrapped blob (wrap) or recovered key material (unwrap)
    --force          replace --out if it already exists (without it: refused; never a key file)
    --iterations <n> (benchmarking only) repeat the operation n times, print timing to stderr

EXAMPLE:
    uacrypt hazmat kalyna-kw wrap --variant 128-128 --key kek.bin --in key-to-wrap.bin --out wrapped.bin
";

const KALYNA_XTS_HELP: &str = "\
uacrypt hazmat kalyna-xts - Kalyna-XTS disk-sector mode, for benchmarking/interop (docs/DECISIONS.md D-31/D-71).

Confidentiality only, no tag - the correct design for disk-sector encryption, not a gap (see
hazmat::kalyna_xts docs). --in must be at least one block long.

USAGE:
    uacrypt hazmat kalyna-xts encrypt --variant <v> --key <path> --tweak <path> --in <path> --out <path> [--iterations <n>] [--force]
    uacrypt hazmat kalyna-xts decrypt --variant <v> --key <path> --tweak <path> --in <path> --out <path> [--iterations <n>] [--force]

FLAGS:
    --variant <v>    one of 128-128, 128-256, 256-256, 256-512, 512-512
    --key <path>     key file - must be exactly the variant's key length
    --tweak <path>   one block's worth of bytes - the data-unit tweak seed (e.g. a sector index
                     encoded into a block-length buffer by the caller; this CLI does not derive one)
    --in <path>      plaintext (encrypt) or ciphertext (decrypt), at least one block
    --out <path>     ciphertext (encrypt) or plaintext (decrypt)
    --force          replace --out if it already exists (without it: refused; never a key file)
    --iterations <n> (benchmarking only) repeat the operation n times, print timing to stderr

EXAMPLE:
    uacrypt hazmat kalyna-xts encrypt --variant 128-128 --key key.bin --tweak tweak.bin --in sector.bin \\
        --out sector.enc
";

const KUPYNA_DIGEST_HELP: &str = "\
uacrypt hazmat kupyna-digest - Kupyna hash with a selectable variant, for benchmarking/interop.

For everyday hashing, `hash` is simpler (fixed to Kupyna-256, no --variant flag needed).

USAGE:
    uacrypt hazmat kupyna-digest --variant <v> --in <path> --out <path> [--iterations <n>] [--force]

FLAGS:
    --variant <v>      256 or 512
    --in <path>        file to hash
    --out <path>       where to write the digest
    --force            replace --out if it already exists (without it: refused; never a key file)
    --iterations <n>   (benchmarking only) re-hash n times, print timing/MB-per-s to stderr

EXAMPLE:
    uacrypt hazmat kupyna-digest --variant 512 --in report.pdf --out report.pdf.kupyna512
";

const STRUMOK_CRYPT_HELP: &str = "\
uacrypt hazmat strumok-crypt - Strumok keystream cipher (XOR-based), for benchmarking/interop.

WARNING: NOT authenticated. A tampered output file decrypts silently into wrong plaintext instead
of an error - there is no tag to detect it. For a file cipher that detects tampering, use
`encrypt`/`decrypt` instead. Also never reuse the same --key/--iv pair for two different messages -
doing so lets an attacker recover both messages by XORing the two ciphertexts together.

USAGE:
    uacrypt hazmat strumok-crypt --variant <v> --key <path> --iv <path> --in <path> --out <path> \\
        [--iterations <n>] [--raw-schedule] [--force]

FLAGS:
    --variant <v>      256 or 512 (key size in bits; IV is always 32 bytes)
    --key <path>       key file - must be exactly the variant's key length
    --iv <path>        IV file - must be exactly 32 bytes
    --in <path>        file to encrypt or decrypt (same operation either way - XOR keystream)
    --out <path>       where to write the result
    --force            replace --out if it already exists (without it: refused; never a key file)
    --iterations <n>   (benchmarking only) repeat n times, print timing/MB-per-s to stderr
    --raw-schedule     (benchmarking only) re-initialize the cipher fresh on every iteration

EXAMPLE:
    uacrypt hazmat strumok-crypt --variant 256 --key key.bin --iv iv.bin --in msg.bin --out msg.enc
";

const HAZMAT_HELP: &str = "\
uacrypt hazmat - low-level DSTU primitives, for benchmarking and interop with other implementations.

These commands have no misuse protection: you choose the mode, nonce, IV and key bytes, and some
detect no tampering at all. A repeated nonce or IV, or a missing tag check, can expose or forge
your data. To protect a file, use `encrypt`/`decrypt`, `box-seal`/`box-open` or `sign`/`verify`
instead. Every run prints a warning to stderr.

USAGE:
    uacrypt hazmat <command> [flags]
    uacrypt hazmat <command> --help    show that command's flags and an example invocation

COMMANDS:
    kalyna-block    Single Kalyna block encrypt/decrypt - exactly one block, no file support.
    kalyna-ccm      Kalyna-CCM authenticated encryption - messages/AAD capped at 255 bytes.
    kalyna-gcm      Kalyna-GCM authenticated encryption - no message-length cap.
    kalyna-gmac     Kalyna-GMAC message authentication (compute/verify a tag, no encryption).
    kalyna-kw       Kalyna key wrap/unwrap - wraps block-aligned key material, not a general cipher.
    kalyna-xts      Kalyna-XTS disk-sector mode - confidentiality only, no tag, by design.
    kupyna-digest   Kupyna hash with a selectable variant (256/512), for benchmarking.
    strumok-crypt   Strumok keystream cipher - NOT authenticated, tampering is never detected.

They take raw key, nonce, IV and tag files (no typed key files) and write raw output with no
container or format version.";

const COMPLETIONS_HELP: &str = "uacrypt completions - print a tab-completion script for your shell.

The script completes command names, subcommands, flags and the fixed values some flags take
(variants, key kinds); other flag values complete as file names. It is static: completing never
runs uacrypt. See docs/CLI.md 'Shell completions' for where each shell loads it from.

USAGE:
    uacrypt completions <bash|zsh|fish|powershell>

EXAMPLE:
    uacrypt completions bash > ~/.local/share/bash-completion/completions/uacrypt
";

const MAN_HELP: &str = "uacrypt man - print the uacrypt(1) manual page (roff) to stdout.

The page holds this overview and every command's --help text.

USAGE:
    uacrypt man

EXAMPLE:
    uacrypt man > ~/.local/share/man/man1/uacrypt.1
";

/// One command's flags, exactly the lists its `parse_*_args` hands to [`ArgScanner::scan`] - so
/// shell completions and the man page cannot offer a flag the parser rejects, or miss one it takes
/// (T-264, `docs/DECISIONS.md` D-257).
pub(crate) struct Flags {
    pub(crate) values: &'static [&'static str],
    pub(crate) bools: &'static [&'static str],
    /// Accepted but never offered: the D-34 benchmark `--iterations` on the everyday commands, and
    /// `decrypt --passphrase`, taken only to refuse it with a hint. A unit test keeps them out of
    /// the help texts too.
    pub(crate) hidden: &'static [&'static str],
    /// Enumerated values, completed instead of file names; every other value flag takes a path.
    pub(crate) choices: &'static [(&'static str, &'static [&'static str])],
}

impl Flags {
    /// The flags completions and the man page show, in the parser's order.
    pub(crate) fn visible(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.values
            .iter()
            .chain(self.bools)
            .copied()
            .filter(|f| !self.hidden.contains(f))
    }
}

/// [`KalynaVariant::parse`]'s names.
const KALYNA_VARIANTS: &[&str] = &["128-128", "128-256", "256-256", "256-512", "512-512"];
/// [`HashBits::parse`]'s names (`kupyna-digest` and `strumok-crypt`).
const BIT_VARIANTS: &[&str] = &["256", "512"];
/// The `key-import --kind` names: every `KeyKind` with a raw layout, which a unit test checks.
const KEY_KINDS: &[&str] = &[
    "symmetric",
    "sign163-secret",
    "sign163-public",
    "sign257-secret",
    "sign257-public",
    "box256-secret",
    "box256-public",
    "box384-secret",
    "box384-public",
    "box512-secret",
    "box512-public",
];

const NO_FLAGS: Flags = Flags {
    values: &[],
    bools: &[],
    hidden: &[],
    choices: &[],
};
const OUT_ONLY_FLAGS: Flags = Flags {
    values: &["--out"],
    ..NO_FLAGS
};
const PUBKEY_FLAGS: Flags = Flags {
    values: &["--key", "--out"],
    ..NO_FLAGS
};
const ENCRYPT_FLAGS: Flags = Flags {
    values: &["--key", "--passphrase-file", "--in", "--out"],
    bools: &["--passphrase", "--force"],
    ..NO_FLAGS
};
const DECRYPT_FLAGS: Flags = Flags {
    hidden: &["--passphrase"],
    ..ENCRYPT_FLAGS
};
const HASH_FLAGS: Flags = Flags {
    values: &["--in", "--check"],
    ..NO_FLAGS
};
const SIGN_FLAGS: Flags = Flags {
    values: &["--key", "--in", "--out", "--iterations"],
    bools: &["--force"],
    hidden: &["--iterations"],
    choices: &[],
};
const VERIFY_FLAGS: Flags = Flags {
    values: &["--key", "--in", "--sig", "--iterations"],
    hidden: &["--iterations"],
    ..NO_FLAGS
};
const KEY_IMPORT_FLAGS: Flags = Flags {
    values: &["--kind", "--in", "--out"],
    choices: &[("--kind", KEY_KINDS)],
    ..NO_FLAGS
};
const BLOCK_FLAGS: Flags = Flags {
    values: &["--variant", "--key", "--in", "--out", "--iterations"],
    bools: &["--raw-schedule", "--force"],
    hidden: &[],
    choices: &[("--variant", KALYNA_VARIANTS)],
};
const KALYNA_AEAD_FLAGS: Flags = Flags {
    values: &[
        "--variant",
        "--key",
        "--nonce",
        "--aad",
        "--in",
        "--out",
        "--tag",
        "--iterations",
    ],
    bools: &["--force"],
    hidden: &[],
    choices: &[("--variant", KALYNA_VARIANTS)],
};
const GMAC_FLAGS: Flags = Flags {
    values: &[
        "--variant",
        "--key",
        "--in",
        "--out",
        "--tag",
        "--iterations",
    ],
    ..KALYNA_AEAD_FLAGS
};
const KW_FLAGS: Flags = Flags {
    values: &["--variant", "--key", "--in", "--out", "--iterations"],
    ..KALYNA_AEAD_FLAGS
};
const XTS_FLAGS: Flags = Flags {
    values: &[
        "--variant",
        "--key",
        "--tweak",
        "--in",
        "--out",
        "--iterations",
    ],
    ..KALYNA_AEAD_FLAGS
};
const DIGEST_FLAGS: Flags = Flags {
    values: &["--variant", "--in", "--out", "--iterations"],
    bools: &["--force"],
    hidden: &[],
    choices: &[("--variant", BIT_VARIANTS)],
};
const STRUMOK_FLAGS: Flags = Flags {
    values: &[
        "--variant",
        "--key",
        "--iv",
        "--in",
        "--out",
        "--iterations",
    ],
    bools: &["--raw-schedule", "--force"],
    hidden: &[],
    choices: &[("--variant", BIT_VARIANTS)],
};

/// The shells `uacrypt completions` writes a script for.
pub(crate) const SHELLS: &[&str] = &["bash", "zsh", "fish", "powershell"];

/// One top-level command: its `--help` text, the words that must come right after it
/// (`kalyna-block encrypt`, `completions bash`), and its flags.
pub(crate) struct Command {
    pub(crate) name: &'static str,
    pub(crate) help: &'static str,
    pub(crate) subcommands: &'static [&'static str],
    pub(crate) flags: &'static Flags,
}

const fn command(name: &'static str, help: &'static str, flags: &'static Flags) -> Command {
    Command {
        name,
        help,
        subcommands: &[],
        flags,
    }
}

const ENCRYPT_DECRYPT: &[&str] = &["encrypt", "decrypt"];

/// Every top-level command - the one table typo suggestions, `uacrypt help <command>`, shell
/// completions and the man page read, so they cannot drift apart. A unit test checks it against
/// [`run`]'s own dispatch arms, another each entry's flags against its parser.
pub(crate) const COMMANDS: &[Command] = &[
    command("keygen", KEYGEN_HELP, &OUT_ONLY_FLAGS),
    command("encrypt", ENCRYPT_HELP, &ENCRYPT_FLAGS),
    command("decrypt", DECRYPT_HELP, &DECRYPT_FLAGS),
    command("hash", HASH_HELP, &HASH_FLAGS),
    command("sign-keygen", SIGN_KEYGEN_HELP, &OUT_ONLY_FLAGS),
    command("sign-pubkey", SIGN_PUBKEY_HELP, &PUBKEY_FLAGS),
    command("sign", SIGN_HELP, &SIGN_FLAGS),
    command("verify", VERIFY_HELP, &VERIFY_FLAGS),
    command("sign-keygen257", SIGN_KEYGEN257_HELP, &OUT_ONLY_FLAGS),
    command("sign-keygen163", SIGN_KEYGEN163_HELP, &OUT_ONLY_FLAGS),
    command("sign-keygen431", SIGN_KEYGEN431_HELP, &OUT_ONLY_FLAGS),
    command("box-keygen", BOX_KEYGEN_HELP, &OUT_ONLY_FLAGS),
    command("box-pubkey", BOX_PUBKEY_HELP, &PUBKEY_FLAGS),
    command("box-seal", BOX_SEAL_HELP, &SIGN_FLAGS),
    command("box-open", BOX_OPEN_HELP, &SIGN_FLAGS),
    command("box-keygen256", BOX_KEYGEN256_HELP, &OUT_ONLY_FLAGS),
    command("box-keygen384", BOX_KEYGEN384_HELP, &OUT_ONLY_FLAGS),
    command("box-keygen512", BOX_KEYGEN512_HELP, &OUT_ONLY_FLAGS),
    command("key-import", KEY_IMPORT_HELP, &KEY_IMPORT_FLAGS),
    Command {
        subcommands: HAZMAT_NAMES,
        ..command("hazmat", HAZMAT_HELP, &NO_FLAGS)
    },
    Command {
        subcommands: SHELLS,
        ..command("completions", COMPLETIONS_HELP, &NO_FLAGS)
    },
    command("man", MAN_HELP, &NO_FLAGS),
];

/// The commands under `uacrypt hazmat` (T-317, D-264), in [`HAZMAT_COMMANDS`]' order.
const HAZMAT_NAMES: &[&str] = &[
    "kalyna-block",
    "kalyna-ccm",
    "kalyna-gcm",
    "kalyna-gmac",
    "kalyna-kw",
    "kalyna-xts",
    "kupyna-digest",
    "strumok-crypt",
];

/// The low-level commands, reachable only as `uacrypt hazmat <name>` (T-317, D-264): kept out of
/// [`COMMANDS`] so the everyday help, suggestions and completions never offer them.
pub(crate) const HAZMAT_COMMANDS: &[Command] = &[
    Command {
        subcommands: ENCRYPT_DECRYPT,
        ..command("kalyna-block", KALYNA_BLOCK_HELP, &BLOCK_FLAGS)
    },
    Command {
        subcommands: ENCRYPT_DECRYPT,
        ..command("kalyna-ccm", KALYNA_CCM_HELP, &KALYNA_AEAD_FLAGS)
    },
    Command {
        subcommands: ENCRYPT_DECRYPT,
        ..command("kalyna-gcm", KALYNA_GCM_HELP, &KALYNA_AEAD_FLAGS)
    },
    Command {
        subcommands: &["compute", "verify"],
        ..command("kalyna-gmac", KALYNA_GMAC_HELP, &GMAC_FLAGS)
    },
    Command {
        subcommands: &["wrap", "unwrap"],
        ..command("kalyna-kw", KALYNA_KW_HELP, &KW_FLAGS)
    },
    Command {
        subcommands: ENCRYPT_DECRYPT,
        ..command("kalyna-xts", KALYNA_XTS_HELP, &XTS_FLAGS)
    },
    command("kupyna-digest", KUPYNA_DIGEST_HELP, &DIGEST_FLAGS),
    command("strumok-crypt", STRUMOK_CRYPT_HELP, &STRUMOK_FLAGS),
];

/// Each hazmat command's `hazmat <name>` form, the suggestion for a near miss of its old name.
const HAZMAT_MOVED: &[&str] = &[
    "hazmat kalyna-block",
    "hazmat kalyna-ccm",
    "hazmat kalyna-gcm",
    "hazmat kalyna-gmac",
    "hazmat kalyna-kw",
    "hazmat kalyna-xts",
    "hazmat kupyna-digest",
    "hazmat strumok-crypt",
];

fn command_help(command: &str) -> Option<&'static str> {
    COMMANDS.iter().find(|c| c.name == command).map(|c| c.help)
}

/// The curve twins T-257 removed, each with the command that replaces it (D-213). Kept out of
/// [`COMMANDS`] so help, suggestions and completions never offer them.
const REMOVED_COMMANDS: &[(&str, &str)] = &[
    ("sign-pubkey257", "sign-pubkey"),
    ("sign257", "sign"),
    ("box-pubkey512", "box-pubkey"),
    ("box-seal512", "box-seal"),
    ("box-open512", "box-open"),
];

fn unknown_command(command: &str) -> CliError {
    if command == "kalyna-cmac" {
        return CliError::RemovedForgeableCmac;
    }
    if let Some(&name) = HAZMAT_NAMES.iter().find(|n| **n == command) {
        return CliError::MovedToHazmat(name);
    }
    if let Some(&(_, replacement)) = REMOVED_COMMANDS.iter().find(|(old, _)| *old == command) {
        return CliError::RemovedCommand {
            command: command.to_string(),
            replacement,
        };
    }
    let names = COMMANDS.iter().map(|c| c.name).chain(["help"]);
    let moved = || {
        let near = suggest(command, HAZMAT_NAMES.iter().copied())?;
        let i = HAZMAT_NAMES.iter().position(|n| *n == near)?;
        HAZMAT_MOVED.get(i).copied()
    };
    CliError::UnknownCommand {
        command: command.to_string(),
        suggestion: suggest(command, names).or_else(moved),
    }
}

/// `cmd other` where `other` is not one of `cmd`'s subcommands; the suggestion is the bare
/// subcommand.
fn unknown_subcommand(cmd: &str, other: &str, choices: &[&'static str]) -> CliError {
    CliError::UnknownCommand {
        command: format!("{cmd} {other}"),
        suggestion: suggest(other, choices.iter().copied()),
    }
}

/// Prints one command's `--help` text to stdout, or [`TOP_LEVEL_HELP`] for anything not in
/// [`COMMANDS`] (including `""`).
fn print_command_help(command: &str) {
    println!("{}", help_text(command));
}

fn help_text(command: &str) -> &'static str {
    let hazmat = || {
        HAZMAT_COMMANDS
            .iter()
            .find(|c| c.name == command)
            .map(|c| c.help)
    };
    command_help(command)
        .or_else(hazmat)
        .unwrap_or(TOP_LEVEL_HELP)
}

/// The one-line stderr warning every `uacrypt hazmat <name>` run prints (T-317, D-264), naming
/// the everyday command to use instead.
fn hazmat_warning(name: &str) -> String {
    let instead = match name {
        "kupyna-digest" => "use 'hash' for file digests",
        "kalyna-gmac" => "use 'sign'/'verify' to authenticate files",
        "kalyna-kw" => "use 'encrypt' or 'box-seal' to protect keys and files",
        _ => "use 'encrypt' for files",
    };
    format!("uacrypt: warning: 'hazmat {name}' is a low-level primitive with no misuse protection - {instead}")
}

/// `uacrypt hazmat <command>` (T-317, D-264): the low-level commands, each warning on stderr
/// before it runs (not for `--help`). No command, or a help flag, prints [`HAZMAT_HELP`].
fn run_hazmat_command(args: &[String]) -> Result<(), CliError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_command_help("hazmat");
        return Ok(());
    };
    if is_help_flag(cmd) {
        print_command_help("hazmat");
        return Ok(());
    }
    if HAZMAT_NAMES.contains(&cmd) && !args[1..].iter().any(|a| is_help_flag(a)) {
        eprintln!("{}", hazmat_warning(cmd));
    }
    match cmd {
        "kalyna-block" => {
            let rest = &args[1..];
            if rest.iter().any(|a| is_help_flag(a)) {
                print_command_help("kalyna-block");
                return Ok(());
            }
            match rest.first().map(String::as_str) {
                Some("encrypt") => run_block_command(false, &parse_block_args(&rest[1..])?),
                Some("decrypt") => run_block_command(true, &parse_block_args(&rest[1..])?),
                Some(other) => Err(unknown_subcommand(
                    "kalyna-block",
                    other,
                    &["encrypt", "decrypt"],
                )),
                None => Err(CliError::MissingSubcommand("encrypt|decrypt")),
            }
        }
        "kalyna-ccm" => {
            let rest = &args[1..];
            if rest.iter().any(|a| is_help_flag(a)) {
                print_command_help("kalyna-ccm");
                return Ok(());
            }
            match rest.first().map(String::as_str) {
                Some("encrypt") => run_ccm_command(false, &parse_ccm_args(&rest[1..])?),
                Some("decrypt") => run_ccm_command(true, &parse_ccm_args(&rest[1..])?),
                Some(other) => Err(unknown_subcommand(
                    "kalyna-ccm",
                    other,
                    &["encrypt", "decrypt"],
                )),
                None => Err(CliError::MissingSubcommand("encrypt|decrypt")),
            }
        }
        cmd @ ("kalyna-gcm" | "kalyna-gmac" | "kalyna-kw" | "kalyna-xts") => {
            dispatch_kalyna_mode(cmd, &args[1..])
        }
        "kupyna-digest" => dispatch_simple(
            "kupyna-digest",
            &args[1..],
            parse_digest_args,
            run_digest_command,
        ),
        "strumok-crypt" => dispatch_simple(
            "strumok-crypt",
            &args[1..],
            parse_strumok_args,
            run_strumok_command,
        ),
        "kalyna-cmac" => Err(CliError::RemovedForgeableCmac),
        other => Err(unknown_subcommand("hazmat", other, HAZMAT_NAMES)),
    }
}

/// `uacrypt help [command]`: no argument prints the top-level help, a known command its own help;
/// anything else is a usage error.
fn run_help_command(rest: &[String]) -> Result<(), CliError> {
    match rest {
        [] => {
            print_command_help("");
            Ok(())
        }
        [cmd] if is_help_flag(cmd) || cmd == "help" => {
            print_command_help("");
            Ok(())
        }
        [cmd] => match command_help(cmd) {
            Some(text) => {
                println!("{text}");
                Ok(())
            }
            None => Err(unknown_command(cmd)),
        },
        [_, extra, ..] => Err(CliError::UnexpectedArgument(extra.clone())),
    }
}

/// Dispatches `sign-keygen`/`sign-keygen163`/`sign-keygen257`/`sign-pubkey`/`sign`/`verify` - split out of [`run`] for
/// the same `clippy::pedantic` line-count reason as [`dispatch_kalyna_mode`] (`docs/DECISIONS.md`
/// D-71's precedent, `docs/TASKS.md` T-124); `cmd` is always one of the six literals [`run`]'s own match arms
/// already narrowed it to. `rest` excludes both the program name and `cmd` itself.
/// Shared "check `--help` once, then parse-and-run" shape every single-purpose command
/// (`kupyna-digest`/`strumok-crypt`/`hash`/`keygen`/`encrypt`/`decrypt`) repeated inline in
/// [`run`] - extracted purely to bring that function's own Cognitive Complexity back under
/// `SonarCloud`'s threshold (`docs/TASKS.md` T-140, `docs/DECISIONS.md` D-94), the same "split out of `run`
/// to satisfy a lint on that one function" precedent [`dispatch_kalyna_mode`]/
/// [`dispatch_sign_command`] already established for `D-71`'s line-count lint. `cmd` is only used
/// for the help text; `parse`/`run` are each command's own existing `parse_*_args`/
/// `run_*_command` pair (or a closure over it, for the two `crypto_secretstream` directions that
/// need a fixed leading `bool`), unchanged.
fn dispatch_simple<T>(
    cmd: &str,
    rest: &[String],
    parse: impl FnOnce(&[String]) -> Result<T, CliError>,
    run: impl FnOnce(&T) -> Result<(), CliError>,
) -> Result<(), CliError> {
    if rest.iter().any(|a| is_help_flag(a)) {
        print_command_help(cmd);
        return Ok(());
    }
    run(&parse(rest)?)
}

fn dispatch_sign_command(cmd: &str, rest: &[String]) -> Result<(), CliError> {
    if rest.iter().any(|a| is_help_flag(a)) {
        print_command_help(cmd);
        return Ok(());
    }
    match cmd {
        "sign-keygen" | "sign-keygen257" => {
            run_sign_keygen257_command(&parse_sign_keygen_args(rest)?)
        }
        "sign-keygen163" => run_sign_keygen163_command(&parse_sign_keygen_args(rest)?),
        "sign-keygen431" => run_sign_keygen431_command(&parse_sign_keygen_args(rest)?),
        "sign-pubkey" => run_sign_pubkey_command(&parse_sign_pubkey_args(rest)?),
        "sign" => run_sign_command(&parse_sign_args(rest)?),
        _ => run_verify_command(&parse_verify_args(rest)?),
    }
}

/// Dispatches `box-keygen`/`box-keygen256`/`box-keygen384`/`box-keygen512`/`box-pubkey`/`box-seal`/
/// `box-open` - same D-71
/// line-count-lint reason as [`dispatch_sign_command`]; `cmd` is always one of the five literals [`run`]'s own match arm
/// already narrowed it to. `rest` excludes both the program name and `cmd` itself.
fn dispatch_box_command(cmd: &str, rest: &[String]) -> Result<(), CliError> {
    if rest.iter().any(|a| is_help_flag(a)) {
        print_command_help(cmd);
        return Ok(());
    }
    match cmd {
        // T-338: the unsuffixed command makes the about-192-bit key.
        "box-keygen" | "box-keygen384" => run_box384_keygen_command(&parse_box_keygen_args(rest)?),
        "box-keygen256" => run_box256_keygen_command(&parse_box_keygen_args(rest)?),
        "box-keygen512" => run_box512_keygen_command(&parse_box_keygen_args(rest)?),
        "box-pubkey" => run_box_pubkey_command(&parse_box_pubkey_args(rest)?),
        "box-seal" => run_box_seal_command(&parse_box_seal_args(rest)?),
        _ => run_box_open_command(&parse_box_open_args(rest)?),
    }
}

/// Dispatches `kalyna-gcm`/`kalyna-gmac`/`kalyna-kw`/`kalyna-xts` - split out of
/// [`run`] purely to keep that function under `clippy::pedantic`'s line-count lint (`docs/DECISIONS.md`
/// D-71); `cmd` is always one of the four literals [`run`]'s own match arm already narrowed it to.
/// `rest` excludes both the program name and `cmd` itself.
fn dispatch_kalyna_mode(cmd: &str, rest: &[String]) -> Result<(), CliError> {
    if rest.iter().any(|a| is_help_flag(a)) {
        print_command_help(cmd);
        return Ok(());
    }
    let sub = rest.first().map(String::as_str);
    match cmd {
        "kalyna-gcm" => match sub {
            Some("encrypt") => run_gcm_command(false, &parse_gcm_args(&rest[1..])?),
            Some("decrypt") => run_gcm_command(true, &parse_gcm_args(&rest[1..])?),
            Some(other) => Err(unknown_subcommand(
                "kalyna-gcm",
                other,
                &["encrypt", "decrypt"],
            )),
            None => Err(CliError::MissingSubcommand("encrypt|decrypt")),
        },
        "kalyna-gmac" => match sub {
            Some("compute") => run_gmac_command(false, &parse_gmac_args(&rest[1..])?),
            Some("verify") => run_gmac_command(true, &parse_gmac_args(&rest[1..])?),
            Some(other) => Err(unknown_subcommand(
                "kalyna-gmac",
                other,
                &["compute", "verify"],
            )),
            None => Err(CliError::MissingSubcommand("compute|verify")),
        },
        "kalyna-kw" => match sub {
            Some("wrap") => run_kw_command(false, &parse_kw_args(&rest[1..])?),
            Some("unwrap") => run_kw_command(true, &parse_kw_args(&rest[1..])?),
            Some(other) => Err(unknown_subcommand("kalyna-kw", other, &["wrap", "unwrap"])),
            None => Err(CliError::MissingSubcommand("wrap|unwrap")),
        },
        _ => match sub {
            Some("encrypt") => run_xts_command(false, &parse_xts_args(&rest[1..])?),
            Some("decrypt") => run_xts_command(true, &parse_xts_args(&rest[1..])?),
            Some(other) => Err(unknown_subcommand(
                "kalyna-xts",
                other,
                &["encrypt", "decrypt"],
            )),
            None => Err(CliError::MissingSubcommand("encrypt|decrypt")),
        },
    }
}

/// Top-level dispatch - `args` excludes the program name (`std::env::args().skip(1)`).
///
/// `uacrypt` with no arguments and `uacrypt --help`/`-h` both print [`TOP_LEVEL_HELP`] and return
/// `Ok(())` - a friendlier default than an error for a CLI's most common first invocation. Every
/// command also accepts `--help`/`-h` anywhere among its own arguments to print that command's own
/// help instead of running it (`docs/TASKS.md` T-108).
///
/// # Errors
///
/// Returns [`CliError::UnknownCommand`] for an unrecognized (sub)command, or whatever the
/// relevant `parse_*_args`/`run_*_command` returns for the matched one.
pub fn run(args: &[String]) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        None => {
            print_command_help("");
            Ok(())
        }
        Some(cmd) if is_help_flag(cmd) => {
            print_command_help("");
            Ok(())
        }
        Some(cmd) if is_version_flag(cmd) => {
            println!(
                "uacrypt {} (container format {CONTAINER_FORMAT_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Some("hazmat") => run_hazmat_command(&args[1..]),
        Some("hash") => dispatch_simple("hash", &args[1..], parse_hash_args, run_hash_command),
        Some("keygen") => {
            dispatch_simple("keygen", &args[1..], parse_keygen_args, run_keygen_command)
        }
        Some("encrypt") => dispatch_simple("encrypt", &args[1..], parse_encrypt_args, |a| {
            run_secretstream_command(false, a)
        }),
        Some("decrypt") => dispatch_simple("decrypt", &args[1..], parse_decrypt_args, |a| {
            run_secretstream_command(true, a)
        }),
        Some(cmd @ ("sign-keygen163" | "sign-keygen431")) => dispatch_sign_command(cmd, &args[1..]),
        Some(cmd @ ("sign-keygen" | "sign-keygen257" | "sign-pubkey" | "sign" | "verify")) => {
            dispatch_sign_command(cmd, &args[1..])
        }
        Some(cmd @ ("box-keygen256" | "box-keygen384")) => dispatch_box_command(cmd, &args[1..]),
        Some(cmd @ ("box-keygen" | "box-keygen512" | "box-pubkey" | "box-seal" | "box-open")) => {
            dispatch_box_command(cmd, &args[1..])
        }
        Some("key-import") => dispatch_simple(
            "key-import",
            &args[1..],
            parse_key_import_args,
            run_key_import_command,
        ),
        Some("help") => run_help_command(&args[1..]),
        Some("completions") => completions::run_completions_command(&args[1..]),
        Some("man") => manpage::run_man_command(&args[1..]),
        Some(other) => Err(unknown_command(other)),
    }
}

#[allow(deprecated)] // the tests check m=163 output against the library's legacy types (T-334)
#[cfg(test)]
mod tests {
    use super::*;
    use dstu_core::hazmat::kupyna::{Kupyna256, Kupyna512};
    use dstu_core::key_line::decode_any;

    #[test]
    fn variant_parse_roundtrips_known_names() {
        assert_eq!(
            KalynaVariant::parse("128-128"),
            Some(KalynaVariant::K128_128)
        );
        assert_eq!(
            KalynaVariant::parse("512-512"),
            Some(KalynaVariant::K512_512)
        );
        assert_eq!(KalynaVariant::parse("nonsense"), None);
    }

    #[test]
    fn variant_lengths_match_dstu_core() {
        assert_eq!(KalynaVariant::K128_128.key_len(), 16);
        assert_eq!(KalynaVariant::K128_128.block_len(), 16);
        assert_eq!(KalynaVariant::K128_256.key_len(), 32);
        assert_eq!(KalynaVariant::K128_256.block_len(), 16);
        assert_eq!(KalynaVariant::K256_512.key_len(), 64);
        assert_eq!(KalynaVariant::K256_512.block_len(), 32);
        assert_eq!(KalynaVariant::K512_512.key_len(), 64);
        assert_eq!(KalynaVariant::K512_512.block_len(), 64);
    }

    #[test]
    fn parse_block_args_requires_all_of_variant_key_in_out() {
        let args = vec!["--variant".to_string(), "128-128".to_string()];
        assert_eq!(parse_block_args(&args), Err(CliError::MissingFlag("key")));
    }

    #[test]
    fn parse_block_args_rejects_unknown_variant() {
        let args = vec![
            "--variant".to_string(),
            "999-999".to_string(),
            "--key".to_string(),
            "k".to_string(),
            "--in".to_string(),
            "i".to_string(),
            "--out".to_string(),
            "o".to_string(),
        ];
        assert_eq!(
            parse_block_args(&args),
            Err(CliError::UnknownVariant("999-999".to_string()))
        );
    }

    #[test]
    fn parse_block_args_happy_path() {
        let args = vec![
            "--variant".to_string(),
            "256-256".to_string(),
            "--key".to_string(),
            "key.bin".to_string(),
            "--in".to_string(),
            "in.bin".to_string(),
            "--out".to_string(),
            "out.bin".to_string(),
            "--iterations".to_string(),
            "1000".to_string(),
            "--raw-schedule".to_string(),
        ];
        let parsed = parse_block_args(&args).expect("valid args should parse");
        assert_eq!(parsed.variant, KalynaVariant::K256_256);
        assert_eq!(parsed.key_path, PathBuf::from("key.bin"));
        assert_eq!(parsed.in_path, PathBuf::from("in.bin"));
        assert_eq!(parsed.out_path, PathBuf::from("out.bin"));
        assert_eq!(parsed.iterations, 1000);
        assert!(parsed.raw_schedule);
    }

    #[test]
    fn run_block_op_encrypt_matches_dstu_core_directly() {
        let key = [0x11u8; 16];
        let block = [0x22u8; 16];
        let expected = Kalyna128_128::encrypt(&key, &block);

        let (out_cached, _) = run_block_op(KalynaVariant::K128_128, &key, &block, false, 1, false);
        assert_eq!(out_cached, expected.to_vec());

        let (out_raw, _) = run_block_op(KalynaVariant::K128_128, &key, &block, false, 1, true);
        assert_eq!(out_raw, expected.to_vec());
    }

    #[test]
    fn run_block_op_decrypt_matches_dstu_core_directly() {
        let key = [0x33u8; 64];
        let block = [0x44u8; 64];
        let ciphertext = Kalyna512_512::encrypt(&key, &block);
        let expected = Kalyna512_512::decrypt(&key, &ciphertext);

        let (out_cached, _) =
            run_block_op(KalynaVariant::K512_512, &key, &ciphertext, true, 1, false);
        assert_eq!(out_cached, expected.to_vec());

        let (out_raw, _) = run_block_op(KalynaVariant::K512_512, &key, &ciphertext, true, 1, true);
        assert_eq!(out_raw, expected.to_vec());
    }

    #[test]
    fn run_block_op_repeated_iterations_give_same_final_result_as_one() {
        let key = [0x55u8; 32];
        let block = [0x66u8; 32];

        let (out_one, _) = run_block_op(KalynaVariant::K256_256, &key, &block, false, 1, false);
        let (out_many, _) = run_block_op(KalynaVariant::K256_256, &key, &block, false, 50, false);
        assert_eq!(out_one, out_many);
    }

    /// A per-test scratch directory under the OS temp dir, cleaned up on drop - avoids collisions
    /// between tests running in parallel.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("uacrypt_test_{label}_{}", std::process::id()));
            std::fs::create_dir_all(&path).expect("create temp dir for test");
            Self(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// T-286: a buffered write that fails only when `finish` flushes it is still an error, and
    /// leaves no output. The temp file is reopened read-only so the flush fails on every OS.
    #[test]
    fn output_flush_failure_at_finish_leaves_no_output() {
        let dir = TempDir::new("output_flush_failure");
        let path = dir.file("out.bin");
        let (output, file) = OutputFile::create(&path, None, false).unwrap();
        drop(file);
        let read_only = std::fs::File::open(output.tmp_path()).unwrap();
        let tmp_path = output.tmp_path().to_path_buf();
        let mut out = Output::File(
            output,
            std::io::BufWriter::with_capacity(IO_BUFFER_BYTES, read_only),
        );
        out.write_all(b"buffered, not yet written").unwrap();

        let err = out.finish(Ok(())).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { path: p, .. } if *p == tmp_path),
            "{err:?}"
        );
        assert!(!path.exists());
        assert!(!tmp_path.exists());
    }

    /// A small, obviously-valid signing-key candidate (`n`'s top byte is `0x04` - see
    /// `dstu_core::hazmat::dstu4145::curve163::order`) for `sign`/`verify` tests that just need
    /// *some* valid key, distinguished only by its low byte - same convention as
    /// `dstu-core`'s own `tests/crypto_sign.rs::small_scalar`.
    fn write_typed_key(path: &std::path::Path, kind: KeyKind, raw: &[u8]) {
        std::fs::write(path, keyfile::encode(kind, raw).as_slice()).expect("write typed key");
    }

    fn small_signing_key(low_byte: u8) -> [u8; 21] {
        let mut out = [0u8; 21];
        out[20] = low_byte;
        out
    }

    #[test]
    fn hash_bits_parse_roundtrips_known_names() {
        assert_eq!(HashBits::parse("256"), Some(HashBits::B256));
        assert_eq!(HashBits::parse("512"), Some(HashBits::B512));
        assert_eq!(HashBits::parse("1024"), None);
    }

    #[test]
    fn parse_digest_args_happy_path() {
        let args = vec![
            "--variant".to_string(),
            "512".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--out".to_string(),
            "digest.bin".to_string(),
            "--iterations".to_string(),
            "42".to_string(),
        ];
        let parsed = parse_digest_args(&args).expect("valid args should parse");
        assert_eq!(parsed.variant, HashBits::B512);
        assert_eq!(parsed.in_path, PathBuf::from("msg.bin"));
        assert_eq!(parsed.out_path, PathBuf::from("digest.bin"));
        assert_eq!(parsed.iterations, 42);
    }

    #[test]
    fn run_digest_command_matches_dstu_core_directly() {
        let dir = TempDir::new("digest");
        let message = b"the quick brown fox";
        std::fs::write(dir.file("msg.bin"), message).expect("write message");

        let args = DigestArgs {
            variant: HashBits::B256,
            in_path: dir.file("msg.bin"),
            out_path: dir.file("digest.bin"),
            iterations: 1,
            force: false,
        };
        run_digest_command(&args).expect("digest command should succeed");

        let written = std::fs::read(dir.file("digest.bin")).expect("read digest output");
        assert_eq!(written, Kupyna256::digest(message).to_vec());
    }

    #[test]
    fn run_digest_command_repeated_iterations_give_same_result_as_one() {
        let dir = TempDir::new("digest_iter");
        std::fs::write(dir.file("msg.bin"), b"repeat me").expect("write message");

        let args_one = DigestArgs {
            variant: HashBits::B512,
            in_path: dir.file("msg.bin"),
            out_path: dir.file("digest_one.bin"),
            iterations: 1,
            force: false,
        };
        run_digest_command(&args_one).expect("first run should succeed");
        let args_many = DigestArgs {
            iterations: 25,
            out_path: dir.file("digest_many.bin"),
            ..args_one
        };
        run_digest_command(&args_many).expect("second run should succeed");

        assert_eq!(
            std::fs::read(dir.file("digest_one.bin")).expect("read"),
            std::fs::read(dir.file("digest_many.bin")).expect("read"),
        );
    }

    /// `run_digest_command` streams `--in` from disk in fixed-size chunks rather than reading it
    /// whole (T-83 follow-up) - every test above uses a message far smaller than one chunk, which
    /// never exercises the multi-chunk read loop. This uses a message several chunk-widths long,
    /// deliberately not a multiple of the chunk size, and checks both the single-pass streaming
    /// path (`iterations <= 1`) and the benchmark path (`iterations > 1`, which chunks an
    /// already-resident buffer instead of re-reading the file) against `hazmat::kupyna` directly.
    #[test]
    fn run_digest_command_streams_multi_chunk_input_correctly() {
        let dir = TempDir::new("digest_multichunk");
        let len = DIGEST_STREAM_CHUNK_BYTES * 3 + 777;
        let message: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(len)
            .map(|b| b.wrapping_mul(97))
            .collect();
        std::fs::write(dir.file("msg.bin"), &message).expect("write message");

        let single_pass_args = DigestArgs {
            variant: HashBits::B512,
            in_path: dir.file("msg.bin"),
            out_path: dir.file("digest_single.bin"),
            iterations: 1,
            force: false,
        };
        run_digest_command(&single_pass_args).expect("single-pass run should succeed");
        assert_eq!(
            std::fs::read(dir.file("digest_single.bin")).expect("read"),
            Kupyna512::digest(&message).to_vec()
        );

        let bench_args = DigestArgs {
            iterations: 3,
            out_path: dir.file("digest_bench.bin"),
            ..single_pass_args
        };
        run_digest_command(&bench_args).expect("benchmark-path run should succeed");
        assert_eq!(
            std::fs::read(dir.file("digest_bench.bin")).expect("read"),
            Kupyna512::digest(&message).to_vec()
        );
    }

    #[test]
    fn parse_hash_args_happy_path() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_hash_args(&args(&["--in", "msg.bin"])),
            Ok(HashArgs::File(Source::File(PathBuf::from("msg.bin"))))
        );
        assert_eq!(
            parse_hash_args(&args(&["--check=SUMS"])),
            Ok(HashArgs::Check(Source::File(PathBuf::from("SUMS"))))
        );
    }

    #[test]
    fn parse_hash_args_requires_exactly_one_of_in_and_check() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_hash_args(&[]),
            Err(CliError::MissingOneOf("in", "check"))
        );
        assert_eq!(
            parse_hash_args(&args(&["--in", "a", "--check", "b"])),
            Err(CliError::ExclusiveFlags("in", "check"))
        );
        assert_eq!(
            parse_hash_args(&args(&["--in", "a", "--out", "b"])),
            Err(CliError::UnknownFlag {
                flag: "--out".to_string(),
                suggestion: None,
            })
        );
    }

    fn check_line(digest: &[u8], path: &str) -> String {
        format!("{}  {path}", hex_lower(digest))
    }

    #[test]
    fn parse_check_list_accepts_the_hash_output_format() {
        let a = Kupyna256::digest(b"a");
        let b = Kupyna256::digest(b"b");
        let text = format!("{}\n{}\n", check_line(&a, "x"), check_line(&b, "dir/y z"));
        assert_eq!(
            parse_check_list(text.as_bytes()),
            Ok(vec![
                CheckEntry {
                    digest: a,
                    path: "x".to_string()
                },
                CheckEntry {
                    digest: b,
                    path: "dir/y z".to_string()
                },
            ])
        );
        let crlf_upper = format!(
            "{}\r\n",
            check_line(&a, "x").to_uppercase().replace("  X", "  x")
        );
        assert_eq!(
            parse_check_list(crlf_upper.as_bytes()).map(|v| v.len()),
            Ok(1)
        );
        assert_eq!(
            parse_check_list(check_line(&a, "x").as_bytes()).map(|v| v.len()),
            Ok(1)
        );
    }

    #[test]
    fn parse_check_list_rejects_everything_else_with_the_line_number() {
        let good = check_line(&Kupyna256::digest(b"a"), "x");
        let hex = &good[..64];
        assert_eq!(parse_check_list(b""), Err(CheckListError::Empty));
        let mut utf8_bom = b"\xef\xbb\xbf".to_vec();
        utf8_bom.extend_from_slice(good.as_bytes());
        assert_eq!(parse_check_list(&utf8_bom).map(|v| v.len()), Ok(1));
        let utf16le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(good.bytes().flat_map(|b| [b, 0]))
            .collect();
        assert_eq!(parse_check_list(&utf16le), Err(CheckListError::Utf16));
        assert_eq!(
            parse_check_list(b"\xfe\xff\x00a"),
            Err(CheckListError::Utf16)
        );
        assert_eq!(parse_check_list(b"\n"), Err(CheckListError::Empty));
        for bad in [
            String::new(),
            format!("{hex} x"),
            format!("{hex} *x"),
            format!("{hex}  "),
            format!("{}  x", &hex[..63]),
            format!("{hex}0  x"),
            format!("{}g  x", &hex[..63]),
            format!("{hex}  x\ty"),
            format!("{hex}  x\u{7f}"),
            format!("{hex}  x\u{9b}"),
            format!("{hex}  x\r\r"),
        ] {
            let text = format!("{good}\n{bad}\n{good}\n");
            assert_eq!(
                parse_check_list(text.as_bytes()),
                Err(CheckListError::Malformed(2)),
                "{bad:?}"
            );
        }
        let mut not_utf8 = format!("{hex}  x").into_bytes();
        not_utf8.push(0xff);
        assert_eq!(
            parse_check_list(&not_utf8),
            Err(CheckListError::Malformed(1))
        );
    }

    #[test]
    fn parse_hash_args_rejects_unknown_flag() {
        assert_eq!(
            parse_hash_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn parse_keygen_args_happy_path() {
        let args = vec!["--out".to_string(), "key.bin".to_string()];
        assert_eq!(
            parse_keygen_args(&args),
            Ok(KeygenArgs {
                out_path: PathBuf::from("key.bin"),
            })
        );
    }

    #[test]
    fn parse_keygen_args_requires_out() {
        assert_eq!(parse_keygen_args(&[]), Err(CliError::MissingFlag("out")));
    }

    #[test]
    fn parse_keygen_args_rejects_unknown_flag() {
        assert_eq!(
            parse_keygen_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    impl WriteOutput for Vec<u8> {
        fn write_all(&mut self, bytes: &[u8]) -> Result<(), CliError> {
            self.extend_from_slice(bytes);
            Ok(())
        }
    }

    /// S1 (a), D-217: binary `--out -` is refused exactly when stdout is a terminal.
    #[test]
    fn binary_output_is_refused_only_on_a_terminal() {
        assert_eq!(
            refuse_binary_to_terminal(true),
            Err(CliError::BinaryToTerminal)
        );
        assert_eq!(refuse_binary_to_terminal(false), Ok(()));
        assert_eq!(CliError::BinaryToTerminal.exit_code(), 2);
    }

    /// An error after stdout output keeps the inner error's exit status.
    #[test]
    fn stdout_incomplete_keeps_the_inner_exit_code() {
        let wrap = |e| CliError::StdoutIncomplete(Box::new(e));
        assert_eq!(wrap(CliError::SecretstreamTruncated).exit_code(), 1);
        assert_eq!(
            wrap(CliError::Io {
                path: PathBuf::from("<stdout>"),
                message: String::new()
            })
            .exit_code(),
            3
        );
        assert!(wrap(CliError::SecretstreamTruncated)
            .to_string()
            .contains("INCOMPLETE"));
    }

    /// Returns one byte per `read`, as a pipe or a slow device may.
    struct Trickle<'a>(&'a [u8]);

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.0[0];
            self.0 = &self.0[1..];
            Ok(1)
        }
    }

    /// D-208: short reads must not produce short non-`Final` records.
    #[test]
    fn short_reads_still_produce_full_non_final_records() {
        let key = dstu_core::crypto_secretstream::Key::from_bytes([7; 32]);
        let plaintext = vec![0xab; 2 * SECRETSTREAM_CHUNK_BYTES + 3];
        let mut file = Vec::new();
        write_secretstream_file(
            &key,
            &mut Trickle(&plaintext),
            &Source::File(PathBuf::from("in")),
            &mut file,
        )
        .expect("encrypt");

        assert_eq!(file[0], dstu_core::crypto_secretstream::FORMAT_VERSION);
        let mut pos = 1 + SECRETSTREAM_HEADER_LEN;
        let mut lengths = Vec::new();
        while pos < file.len() {
            let len = u32::from_le_bytes(file[pos + 1..pos + 5].try_into().unwrap()) as usize;
            lengths.push((file[pos], len));
            pos += 5 + len + SECRETSTREAM_TAG_LEN;
        }
        assert_eq!(
            lengths,
            [
                (0x00, SECRETSTREAM_CHUNK_BYTES),
                (0x00, SECRETSTREAM_CHUNK_BYTES),
                (0x03, 3)
            ]
        );
    }

    #[test]
    fn run_keygen_command_writes_a_typed_key_usable_by_encrypt() {
        let dir = TempDir::new("keygen");
        let args = KeygenArgs {
            out_path: dir.file("key.bin"),
        };
        run_keygen_command(&args).expect("keygen should succeed");

        let key_text = std::fs::read(dir.file("key.bin")).expect("read generated key");
        let key = decode_any(&key_text).expect("a typed key line");
        assert_eq!((key.kind(), key.as_bytes().len()), (KeyKind::Symmetric, 32));

        // The generated key is a real, usable crypto_secretstream key, not just 32 arbitrary
        // bytes - round-trip it through encrypt/decrypt to prove it, rather than only checking
        // the length.
        std::fs::write(dir.file("msg.bin"), b"keygen output must actually work").expect("write");
        let enc_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.enc")),
            force: false,
        };
        run_secretstream_command(false, &enc_args).expect("encrypt with generated key");
        let dec_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("msg.enc")),
            out_path: Sink::File(dir.file("msg.dec")),
            force: false,
        };
        run_secretstream_command(true, &dec_args).expect("decrypt with generated key");
        assert_eq!(
            std::fs::read(dir.file("msg.dec")).expect("read decrypted"),
            b"keygen output must actually work"
        );
    }

    #[test]
    fn run_keygen_command_produces_distinct_keys_each_call() {
        let dir = TempDir::new("keygen_distinct");
        run_keygen_command(&KeygenArgs {
            out_path: dir.file("key1.bin"),
        })
        .expect("first keygen should succeed");
        run_keygen_command(&KeygenArgs {
            out_path: dir.file("key2.bin"),
        })
        .expect("second keygen should succeed");

        let key1 = std::fs::read(dir.file("key1.bin")).expect("read key1");
        let key2 = std::fs::read(dir.file("key2.bin")).expect("read key2");
        assert_ne!(key1, key2, "two keygen calls must not produce the same key");
    }

    /// "Fool" test - pointing `--out` at a directory (an easy copy-paste mistake) must be a clean
    /// error, not a panic, same convention as `run_secretstream_command`'s directory tests. Which
    /// error is OS-specific: on Unix `O_CREAT | O_EXCL` on an existing directory is `EEXIST`, so
    /// T-241's refusal (`KeyFileExists`) fires; Windows reports access denied (`Io`). Found by the
    /// first Unix run of these tests (Pi, 2026-09-24).
    #[test]
    fn run_keygen_command_directory_as_out_is_io_error_not_panic() {
        let dir = TempDir::new("keygen_dir_out");
        std::fs::create_dir_all(dir.file("a_directory")).expect("create sub-directory");

        let args = KeygenArgs {
            out_path: dir.file("a_directory"),
        };
        let result = run_keygen_command(&args);
        #[cfg(unix)]
        assert!(matches!(result, Err(CliError::KeyFileExists(_))));
        #[cfg(not(unix))]
        assert!(matches!(result, Err(CliError::Io { .. })));
    }

    #[test]
    fn run_keygen_dispatches_through_top_level_run() {
        let dir = TempDir::new("keygen_dispatch");
        let args: Vec<String> = [
            "keygen",
            "--out",
            dir.file("key.bin").to_str().expect("valid utf-8 path"),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&args).expect("keygen dispatch should succeed");
        let key_text = std::fs::read(dir.file("key.bin")).expect("read");
        assert_eq!(
            decode_any(&key_text).map(|key| key.kind()),
            Ok(KeyKind::Symmetric)
        );
    }

    /// Writes a one-line check file for `message` (stored at `msg.bin`) with `digest` listed.
    fn write_check_list(dir: &TempDir, message: &[u8], digest: &[u8]) -> PathBuf {
        std::fs::write(dir.file("msg.bin"), message).expect("write message");
        let path = dir.file("msg.bin");
        let line = check_line(digest, path.to_str().expect("valid utf-8 path"));
        std::fs::write(dir.file("SUMS"), format!("{line}\n")).expect("write check list");
        dir.file("SUMS")
    }

    /// `hash` is fixed to Kupyna-256 and must genuinely stream a multi-chunk, non-chunk-aligned
    /// message from disk: the check passes against `dstu-core`'s one-shot digest and fails against
    /// any other digest.
    #[test]
    fn run_hash_command_matches_dstu_core_kupyna256_directly() {
        let dir = TempDir::new("hash_multichunk");
        let len = SIGN_STREAM_CHUNK_BYTES * 2 + 513;
        let message: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(len)
            .map(|b| b.wrapping_mul(53))
            .collect();
        let list = write_check_list(&dir, &message, &Kupyna256::digest(&message));
        run_hash_command(&HashArgs::Check(Source::File(list)))
            .expect("the listed digest must match");

        let mut wrong = Kupyna256::digest(&message);
        wrong[31] ^= 1;
        let list = write_check_list(&dir, &message, &wrong);
        assert_eq!(
            run_hash_command(&HashArgs::Check(Source::File(list))),
            Err(CliError::HashCheckFailed {
                failed: 1,
                total: 1
            })
        );
    }

    #[test]
    fn run_dispatches_hash_command_correctly() {
        let dir = TempDir::new("hash_dispatch");
        let list = write_check_list(&dir, b"dispatch me", &Kupyna256::digest(b"dispatch me"));
        let list = list.to_str().expect("valid utf-8 path");
        let args: Vec<String> = ["hash", "--check", list]
            .into_iter()
            .map(String::from)
            .collect();
        run(&args).expect("hash dispatch should succeed");
    }

    #[test]
    fn parse_ccm_args_requires_nonce_and_tag() {
        let args = vec![
            "--variant".to_string(),
            "128-128".to_string(),
            "--key".to_string(),
            "k".to_string(),
        ];
        assert_eq!(parse_ccm_args(&args), Err(CliError::MissingFlag("nonce")));
    }

    #[test]
    fn parse_ccm_args_happy_path_with_optional_aad() {
        let args = vec![
            "--variant".to_string(),
            "256-256".to_string(),
            "--key".to_string(),
            "key.bin".to_string(),
            "--nonce".to_string(),
            "nonce.bin".to_string(),
            "--aad".to_string(),
            "aad.bin".to_string(),
            "--in".to_string(),
            "in.bin".to_string(),
            "--out".to_string(),
            "out.bin".to_string(),
            "--tag".to_string(),
            "tag.bin".to_string(),
        ];
        let parsed = parse_ccm_args(&args).expect("valid args should parse");
        assert_eq!(parsed.variant, KalynaVariant::K256_256);
        assert_eq!(parsed.aad_path, Some(PathBuf::from("aad.bin")));
        assert_eq!(parsed.tag_path, PathBuf::from("tag.bin"));
    }

    #[test]
    fn parse_ccm_args_aad_defaults_to_none() {
        let args = vec![
            "--variant".to_string(),
            "128-128".to_string(),
            "--key".to_string(),
            "key.bin".to_string(),
            "--nonce".to_string(),
            "nonce.bin".to_string(),
            "--in".to_string(),
            "in.bin".to_string(),
            "--out".to_string(),
            "out.bin".to_string(),
            "--tag".to_string(),
            "tag.bin".to_string(),
        ];
        let parsed = parse_ccm_args(&args).expect("valid args should parse");
        assert_eq!(parsed.aad_path, None);
    }

    #[test]
    fn run_ccm_command_round_trip_matches_dstu_core_directly() {
        // Encrypt no longer takes `--nonce` as an input (T-82/D-40: the CLI generates a fresh
        // random nonce itself and writes it to `--nonce`, so there is nothing for a caller to
        // misconfigure) - so this can no longer compare against a fixed-nonce direct `hazmat`
        // call. It instead round-trips purely through the CLI and separately checks the nonce
        // file that came out was actually used (by re-deriving the tag/ciphertext from it).
        let dir = TempDir::new("kalyna_ccm");
        let key = [0x11u8; 16];
        let aad = b"header".to_vec();
        let plaintext = b"short message".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("aad.bin"), &aad).expect("write aad");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: Some(dir.file("aad.bin")),
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        run_ccm_command(false, &encrypt_args).expect("encrypt should succeed");

        let generated_nonce = std::fs::read(dir.file("nonce.bin")).expect("read generated nonce");
        assert_eq!(generated_nonce.len(), 16);

        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&generated_nonce);
        let expected_cipher = Kalyna128_128Ccm::new(&key);
        let mut expected_buf = plaintext.clone();
        let expected_tag = expected_cipher
            .seal_in_place(&nonce_arr, &aad, &mut expected_buf)
            .expect("direct seal with the generated nonce should succeed");
        assert_eq!(
            std::fs::read(dir.file("ct.bin")).expect("read"),
            expected_buf
        );
        assert_eq!(
            std::fs::read(dir.file("tag.bin")).expect("read"),
            expected_tag.to_vec()
        );

        let decrypt_args = CcmArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        run_ccm_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(std::fs::read(dir.file("pt.bin")).expect("read"), plaintext);
    }

    /// "Fool" test (T-234/D-205): DSTU 7624:2014 §13.1 requires a non-empty plaintext, so an empty
    /// `--in` is rejected before anything is written.
    #[test]
    fn run_ccm_command_empty_input_is_rejected() {
        let dir = TempDir::new("kalyna_ccm_empty");
        std::fs::write(dir.file("key.bin"), [0x55u8; 16]).expect("write key");
        std::fs::write(dir.file("in.bin"), []).expect("write empty input");
        let args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_ccm_command(false, &args),
            Err(CliError::EmptyInput("kalyna-ccm"))
        );
        assert!(!dir.file("out.bin").exists());
        assert!(!dir.file("tag.bin").exists());
    }

    #[test]
    fn run_ccm_command_encrypt_generates_a_fresh_nonce_each_call() {
        let dir = TempDir::new("kalyna_ccm_fresh_nonce");
        let key = [0x55u8; 16];
        let plaintext = b"same input twice".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let base_args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce1.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct1.bin"),
            tag_path: dir.file("tag1.bin"),
            iterations: 1,
            force: false,
        };
        run_ccm_command(false, &base_args).expect("first encrypt should succeed");

        let second_args = CcmArgs {
            nonce_path: dir.file("nonce2.bin"),
            out_path: dir.file("ct2.bin"),
            tag_path: dir.file("tag2.bin"),
            ..base_args
        };
        run_ccm_command(false, &second_args).expect("second encrypt should succeed");

        let nonce1 = std::fs::read(dir.file("nonce1.bin")).expect("read nonce1");
        let nonce2 = std::fs::read(dir.file("nonce2.bin")).expect("read nonce2");
        assert_ne!(
            nonce1, nonce2,
            "two encrypt calls with the same key/plaintext must not reuse a nonce"
        );
    }

    #[test]
    fn run_ccm_command_decrypt_rejects_tampered_ciphertext_without_writing_out() {
        let dir = TempDir::new("kalyna_ccm_tamper");
        let key = [0x33u8; 16];
        let plaintext = b"do not trust me".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        run_ccm_command(false, &encrypt_args).expect("encrypt should succeed");

        let mut tampered = std::fs::read(dir.file("ct.bin")).expect("read ciphertext");
        tampered[0] ^= 0x01;
        std::fs::write(dir.file("ct.bin"), &tampered).expect("write tampered ciphertext");

        let decrypt_args = CcmArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        let result = run_ccm_command(true, &decrypt_args);
        assert_eq!(result, Err(CliError::CcmVerifyFailed));
        assert!(!dir.file("pt.bin").exists());
    }

    #[test]
    fn parse_encrypt_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "key.bin".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--out".to_string(),
            "sealed.bin".to_string(),
        ];
        assert_eq!(
            parse_encrypt_args(&args),
            Ok(SecretstreamArgs {
                credential: Credential::Key(PathBuf::from("key.bin")),
                in_path: Source::File(PathBuf::from("msg.bin")),
                out_path: Sink::File(PathBuf::from("sealed.bin")),
                force: false,
            })
        );
    }

    #[test]
    fn parse_encrypt_args_requires_a_credential_in_out() {
        assert_eq!(
            parse_encrypt_args(&["--in".to_string(), "m".to_string()]),
            Err(CliError::MissingOneOf("key", "passphrase"))
        );
        assert_eq!(
            parse_encrypt_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("in"))
        );
        assert_eq!(
            parse_encrypt_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "m".to_string(),
            ]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_encrypt_args_rejects_unknown_flag() {
        assert_eq!(
            parse_encrypt_args(&["--nonce".to_string(), "n.bin".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--nonce".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn run_secretstream_command_round_trip_matches_dstu_core_directly() {
        use dstu_core::crypto_secretstream::{
            FileDecryptor, FileEncryptor, Key, CHUNK_BYTES, MAX_RECORD_BYTES,
        };
        let dir = TempDir::new("secretstream_roundtrip");
        let key_bytes = [0x22u8; 32];
        let plaintext = b"short message".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key_bytes);
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        // The library opens what the command wrote.
        let key = Key::from_bytes(key_bytes);
        let sealed = std::fs::read(dir.file("sealed.bin")).expect("read sealed");
        let mut dec = FileDecryptor::new(&key);
        let (mut plain, mut opened) = ([0u8; CHUNK_BYTES], Vec::new());
        let mut rest = &sealed[..];
        while rest.len() >= dec.next_len() {
            let (record, tail) = rest.split_at(dec.next_len());
            let n = dec.feed(record, &mut plain).expect("feed");
            opened.extend_from_slice(&plain[..n]);
            rest = tail;
        }
        assert_eq!(rest, []);
        let n = dec.finish(&mut plain).expect("finish");
        opened.extend_from_slice(&plain[..n]);
        assert_eq!(opened, plaintext);

        // The command opens what the library wrote.
        let (mut enc, prefix) = FileEncryptor::init(&key).expect("init");
        let mut record = [0u8; MAX_RECORD_BYTES];
        let n = enc.seal_final(&plaintext, &mut record).expect("seal");
        std::fs::write(dir.file("lib.bin"), [&prefix[..], &record[..n]].concat()).expect("write");
        let decrypt_args = SecretstreamArgs {
            in_path: Source::File(dir.file("lib.bin")),
            out_path: Sink::File(dir.file("pt.bin")),
            ..encrypt_args
        };
        run_secretstream_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(std::fs::read(dir.file("pt.bin")).expect("read"), plaintext);
    }

    #[test]
    fn run_secretstream_command_encrypt_generates_a_fresh_header_each_call() {
        let dir = TempDir::new("secretstream_fresh_header");
        let key = [0x44u8; 32];
        let plaintext = b"same input twice".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let base_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed1.bin")),
            force: false,
        };
        run_secretstream_command(false, &base_args).expect("first encrypt should succeed");

        let second_args = SecretstreamArgs {
            out_path: Sink::File(dir.file("sealed2.bin")),
            ..base_args
        };
        run_secretstream_command(false, &second_args).expect("second encrypt should succeed");

        let sealed1 = std::fs::read(dir.file("sealed1.bin")).expect("read sealed1");
        let sealed2 = std::fs::read(dir.file("sealed2.bin")).expect("read sealed2");
        assert_ne!(
            &sealed1[1..=SECRETSTREAM_HEADER_LEN],
            &sealed2[1..=SECRETSTREAM_HEADER_LEN],
            "two encrypt calls with the same key/plaintext must not reuse a header"
        );
    }

    #[test]
    fn run_secretstream_command_decrypt_rejects_tampered_ciphertext_without_writing_out() {
        let dir = TempDir::new("secretstream_tamper");
        let key = [0x66u8; 32];
        let plaintext = b"do not trust me".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        let mut tampered = std::fs::read(dir.file("sealed.bin")).expect("read sealed");
        // First ciphertext byte: after the version byte, the header and the record's tag+length.
        tampered[1 + SECRETSTREAM_HEADER_LEN + 5] ^= 0x01;
        std::fs::write(dir.file("sealed.bin"), &tampered).expect("write tampered output");

        let decrypt_args = SecretstreamArgs {
            in_path: Source::File(dir.file("sealed.bin")),
            out_path: Sink::File(dir.file("pt.bin")),
            ..encrypt_args
        };
        let result = run_secretstream_command(true, &decrypt_args);
        assert_eq!(result, Err(CliError::SecretstreamVerifyFailed));
        assert!(!dir.file("pt.bin").exists());
    }

    /// A file several chunks long (`SECRETSTREAM_CHUNK_BYTES` = 8 KiB) round-trips end to end -
    /// proving the chunked framing actually reaches multiple records, not just a single-chunk
    /// happy path.
    #[test]
    fn run_secretstream_command_multi_chunk_message_round_trips() {
        let dir = TempDir::new("secretstream_large");
        let key = [0x77u8; 32];
        let large: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(SECRETSTREAM_CHUNK_BYTES * 3 + 777)
            .collect();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), &large).expect("write input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        let decrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("sealed.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        run_secretstream_command(true, &decrypt_args).expect("decrypt should succeed");

        let round_tripped = std::fs::read(dir.file("out.bin")).expect("read output");
        assert_eq!(round_tripped, large);
    }

    /// "Fool" test - an empty `--in` is a degenerate but entirely legal input: a single
    /// zero-length `Final` chunk, not an error.
    #[test]
    fn run_secretstream_command_empty_file_round_trips() {
        let dir = TempDir::new("secretstream_empty");
        let key = [0x11u8; 32];
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), []).expect("write empty input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        let decrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("sealed.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        run_secretstream_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(std::fs::read(dir.file("out.bin")).expect("read output"), []);
    }

    /// "Fool" test - a key file that's the wrong length (a common real mistake: a truncated
    /// download, a copy-paste that dropped bytes) must be a clean, typed error, not a panic or a
    /// silently-zero-padded key.
    #[test]
    fn run_secretstream_command_raw_key_file_is_rejected() {
        let dir = TempDir::new("secretstream_wrong_key_len");
        std::fs::write(dir.file("key.bin"), [0u8; 31]).expect("write short key");
        std::fs::write(dir.file("in.bin"), b"data").expect("write input");

        let args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        assert_eq!(
            run_secretstream_command(false, &args),
            Err(CliError::KeyFileNotTyped(dir.file("key.bin")))
        );
        assert!(!dir.file("out.bin").exists());
    }

    /// "Fool" test - pointing `--in` at a path that doesn't exist at all (typo'd filename) must be
    /// a clean `Io` error, not a panic.
    #[test]
    fn run_secretstream_command_nonexistent_input_is_io_error_not_panic() {
        let dir = TempDir::new("secretstream_no_input");
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &[0u8; 32]);

        let args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("does_not_exist.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        assert!(matches!(
            run_secretstream_command(false, &args),
            Err(CliError::Io { .. })
        ));
        assert!(!dir.file("out.bin").exists());
    }

    /// "Fool" test - pointing `--in` at a directory instead of a file (an easy copy-paste mistake
    /// with a path variable) must be a clean `Io` error, not a panic.
    #[test]
    fn run_secretstream_command_directory_as_input_is_io_error_not_panic() {
        let dir = TempDir::new("secretstream_dir_input");
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &[0u8; 32]);
        std::fs::create_dir_all(dir.file("a_directory")).expect("create sub-directory");

        let args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("a_directory")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        assert!(matches!(
            run_secretstream_command(false, &args),
            Err(CliError::Io { .. })
        ));
        assert!(!dir.file("out.bin").exists());
    }

    /// "Fool" test - passing the same path for `--in` and `--out` (an easy mistake when scripting
    /// "encrypt this file in place"): refused without `--force` (T-258, D-214), round-trips with
    /// it. The temp-file-then-rename atomicity (module doc) is what
    /// keeps this safe under genuine streaming I/O, not a whole-buffer read like the old
    /// `crypto_secretbox`-backed command relied on.
    #[test]
    fn run_secretstream_command_in_and_out_same_path_round_trips() {
        let dir = TempDir::new("secretstream_same_path");
        let key = [0x55u8; 32];
        let plaintext = b"overwrite me in place".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("data.bin"), &plaintext).expect("write input");

        let refused = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("data.bin")),
            out_path: Sink::File(dir.file("data.bin")),
            force: false,
        };
        assert!(matches!(
            run_secretstream_command(false, &refused),
            Err(CliError::OutputExists {
                same_as_input: true,
                ..
            })
        ));
        assert_eq!(
            std::fs::read(dir.file("data.bin")).expect("read"),
            plaintext
        );

        let encrypt_args = SecretstreamArgs {
            force: true,
            ..refused
        };
        run_secretstream_command(false, &encrypt_args).expect("in-place encrypt should succeed");
        assert_ne!(
            std::fs::read(dir.file("data.bin")).expect("read"),
            plaintext,
            "the file must now hold sealed output, not the original plaintext"
        );

        run_secretstream_command(true, &encrypt_args).expect("in-place decrypt should succeed");
        assert_eq!(
            std::fs::read(dir.file("data.bin")).expect("read"),
            plaintext
        );
    }

    /// "Fool" test - decrypting a file that was never produced by `encrypt` at all (random garbage
    /// of plausible length, not a tampered-but-otherwise-real sealed file) must fail cleanly and
    /// must not write `--out` - a distinct code path from
    /// `run_secretstream_command_decrypt_rejects_tampered_ciphertext_without_writing_out`, which
    /// starts from real `encrypt` output.
    #[test]
    fn run_secretstream_command_decrypt_rejects_never_sealed_garbage_without_writing_out() {
        let dir = TempDir::new("secretstream_garbage");
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &[0x88u8; 32]);
        std::fs::write(dir.file("garbage.bin"), [0x99u8; 64]).expect("write garbage");

        let args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("garbage.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        // 64 bytes of garbage: the first byte is read as the format version (D-208), and 0x99 is
        // not one, so this fails before any key material is used.
        assert_eq!(
            run_secretstream_command(true, &args),
            Err(CliError::SecretstreamUnsupportedVersion(0x99))
        );
        assert!(!dir.file("out.bin").exists());
    }

    /// "Attack" test (D-64) - `--in` cut off before a `Final` chunk was ever written must be
    /// rejected as truncated, not silently accepted as a shorter message.
    #[test]
    fn run_secretstream_command_decrypt_rejects_truncated_stream_without_writing_out() {
        let dir = TempDir::new("secretstream_truncated");
        let key = [0x33u8; 32];
        let plaintext = b"a message that gets cut short".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        let sealed = std::fs::read(dir.file("sealed.bin")).expect("read sealed");
        let cut = &sealed[..sealed.len() - 1];
        std::fs::write(dir.file("truncated.bin"), cut).expect("write truncated output");

        let decrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("truncated.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        assert_eq!(
            run_secretstream_command(true, &decrypt_args),
            Err(CliError::SecretstreamTruncated)
        );
        assert!(!dir.file("out.bin").exists());
    }

    /// "Attack" test (D-64) - extra bytes appended after a legitimate `Final` chunk (an extension/
    /// append attack) must be rejected, not silently ignored.
    #[test]
    fn run_secretstream_command_decrypt_rejects_trailing_data_without_writing_out() {
        let dir = TempDir::new("secretstream_trailing");
        let key = [0x99u8; 32];
        let plaintext = b"legit message".to_vec();
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("in.bin")),
            out_path: Sink::File(dir.file("sealed.bin")),
            force: false,
        };
        run_secretstream_command(false, &encrypt_args).expect("encrypt should succeed");

        let mut extended = std::fs::read(dir.file("sealed.bin")).expect("read sealed");
        extended.push(0xAA);
        std::fs::write(dir.file("extended.bin"), &extended).expect("write extended output");

        let decrypt_args = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("extended.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        assert_eq!(
            run_secretstream_command(true, &decrypt_args),
            Err(CliError::SecretstreamTrailingData)
        );
        assert!(!dir.file("out.bin").exists());
    }

    /// "Fool" test - hashing an empty file must succeed and produce Kupyna-256's real empty-input
    /// digest, not an error - an empty file is a degenerate but entirely legal input.
    #[test]
    fn run_hash_command_empty_file_produces_the_empty_input_digest() {
        let dir = TempDir::new("hash_empty");
        let list = write_check_list(&dir, &[], &Kupyna256::digest(&[]));
        run_hash_command(&HashArgs::Check(Source::File(list)))
            .expect("hashing an empty file must succeed");
    }

    /// "Fool" test - `--iterations 0` (a plausible off-by-one from a user expecting "0 extra
    /// iterations") must behave exactly like `--iterations 1`, not silently skip hashing and write
    /// an empty/missing digest.
    #[test]
    fn run_digest_command_iterations_zero_behaves_like_one() {
        let dir = TempDir::new("digest_iterations_zero");
        let message = b"same input, different iterations value";
        std::fs::write(dir.file("msg.bin"), message).expect("write message");

        run_digest_command(&DigestArgs {
            variant: HashBits::B256,
            in_path: dir.file("msg.bin"),
            out_path: dir.file("digest_zero.bin"),
            iterations: 0,
            force: false,
        })
        .expect("iterations=0 must still hash successfully");
        run_digest_command(&DigestArgs {
            variant: HashBits::B256,
            in_path: dir.file("msg.bin"),
            out_path: dir.file("digest_one.bin"),
            iterations: 1,
            force: false,
        })
        .expect("iterations=1 baseline");

        assert_eq!(
            std::fs::read(dir.file("digest_zero.bin")).expect("read"),
            std::fs::read(dir.file("digest_one.bin")).expect("read")
        );
    }

    /// "Fool" test - a key file that's the wrong length for the chosen Kalyna variant must be a
    /// clean typed error, not a panic - the `kalyna-ccm` counterpart to the `encrypt`/`decrypt`
    /// version of this test above.
    #[test]
    fn run_ccm_command_wrong_key_length_is_rejected() {
        let dir = TempDir::new("ccm_wrong_key_len");
        std::fs::write(dir.file("key.bin"), [0u8; 15]).expect("write short key"); // K128_128 wants 16
        std::fs::write(dir.file("in.bin"), b"data").expect("write input");

        let args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_ccm_command(false, &args),
            Err(CliError::WrongLength {
                what: LengthOf::Key,
                expected: 16,
                actual: 15,
            })
        );
        assert!(!dir.file("out.bin").exists());
    }

    /// "Fool" test - on `decrypt`, a `--nonce` file of the wrong length (e.g. hand-edited or copied
    /// from a different variant) must be a clean typed error, not a panic or silent truncation.
    #[test]
    fn run_ccm_command_wrong_nonce_length_on_decrypt_is_rejected() {
        let dir = TempDir::new("ccm_wrong_nonce_len");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("nonce.bin"), [0u8; 15]).expect("write short nonce"); // wants 16
        std::fs::write(dir.file("tag.bin"), [0u8; 16]).expect("write tag");
        std::fs::write(dir.file("in.bin"), b"ciphertext-ish!!").expect("write input");

        let args = CcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_ccm_command(true, &args),
            Err(CliError::WrongLength {
                what: LengthOf::Nonce,
                expected: 16,
                actual: 15,
            })
        );
        assert!(!dir.file("out.bin").exists());
    }

    #[test]
    fn run_dispatches_encrypt_and_decrypt_correctly() {
        let dir = TempDir::new("secretbox_dispatch");
        let key = [0x88u8; 32];
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &key);
        std::fs::write(dir.file("in.bin"), b"dispatch me").expect("write input");

        let key_str = dir
            .file("key.bin")
            .to_str()
            .expect("valid utf-8 path")
            .to_string();
        let encrypt_args: Vec<String> = [
            "encrypt",
            "--key",
            key_str.as_str(),
            "--in",
            dir.file("in.bin").to_str().expect("valid utf-8 path"),
            "--out",
            dir.file("sealed.bin").to_str().expect("valid utf-8 path"),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&encrypt_args).expect("encrypt dispatch should succeed");

        let decrypt_args: Vec<String> = [
            "decrypt",
            "--key",
            key_str.as_str(),
            "--in",
            dir.file("sealed.bin").to_str().expect("valid utf-8 path"),
            "--out",
            dir.file("pt.bin").to_str().expect("valid utf-8 path"),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&decrypt_args).expect("decrypt dispatch should succeed");

        assert_eq!(
            std::fs::read(dir.file("pt.bin")).expect("read"),
            b"dispatch me"
        );
    }

    #[test]
    fn parse_strumok_args_requires_key_and_iv() {
        let args = vec![
            "--variant".to_string(),
            "256".to_string(),
            "--key".to_string(),
            "k".to_string(),
        ];
        assert_eq!(parse_strumok_args(&args), Err(CliError::MissingFlag("iv")));
    }

    #[test]
    fn run_strumok_command_matches_dstu_core_directly() {
        let dir = TempDir::new("strumok");
        let key = [0x44u8; 32];
        let iv = [0x55u8; 32];
        let plaintext = b"hello stream cipher world!".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("iv.bin"), iv).expect("write iv");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let args = StrumokArgs {
            variant: HashBits::B256,
            key_path: dir.file("key.bin"),
            iv_path: dir.file("iv.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            iterations: 1,
            raw_schedule: false,
            force: false,
        };
        run_strumok_command(&args).expect("strumok command should succeed");

        let mut expected = plaintext.clone();
        Strumok256::new(&key, &iv).apply_keystream(&mut expected);
        assert_eq!(std::fs::read(dir.file("out.bin")).expect("read"), expected);
    }

    #[test]
    fn run_strumok_command_is_its_own_inverse() {
        let dir = TempDir::new("strumok_roundtrip");
        let key = [0x66u8; 64];
        let iv = [0x77u8; 32];
        let plaintext = b"round trip me please".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("iv.bin"), iv).expect("write iv");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = StrumokArgs {
            variant: HashBits::B512,
            key_path: dir.file("key.bin"),
            iv_path: dir.file("iv.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            iterations: 1,
            raw_schedule: false,
            force: false,
        };
        run_strumok_command(&encrypt_args).expect("encrypt should succeed");

        let decrypt_args = StrumokArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        run_strumok_command(&decrypt_args).expect("decrypt should succeed");

        assert_eq!(std::fs::read(dir.file("pt.bin")).expect("read"), plaintext);
    }

    /// `run_strumok_command` streams `--in` to `--out` in fixed-size chunks for real (`iterations
    /// <= 1`) usage rather than reading the whole file (D-42's policy, applied here after
    /// `kupyna-digest`). Every test above uses a message far smaller than one chunk, which never
    /// exercises the multi-chunk read/apply/write loop or a chunk boundary falling mid-keystream
    /// (the exact case T-24's `apply_keystream` chunk-invariance property test already covers at
    /// the `hazmat` level - this checks the CLI wiring puts it to use correctly end to end).
    #[test]
    fn run_strumok_command_streams_multi_chunk_input_correctly() {
        let dir = TempDir::new("strumok_multichunk");
        let key = [0x22u8; 64];
        let iv = [0x33u8; 32];
        let len = STRUMOK_STREAM_CHUNK_BYTES * 2 + 555; // deliberately not chunk-aligned
        let plaintext: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(len)
            .map(|b| b.wrapping_mul(61))
            .collect();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("iv.bin"), iv).expect("write iv");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let args = StrumokArgs {
            variant: HashBits::B512,
            key_path: dir.file("key.bin"),
            iv_path: dir.file("iv.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            iterations: 1,
            raw_schedule: false,
            force: false,
        };
        run_strumok_command(&args).expect("strumok command should succeed");

        let mut expected = plaintext.clone();
        Strumok512::new(&key, &iv).apply_keystream(&mut expected);
        assert_eq!(std::fs::read(dir.file("out.bin")).expect("read"), expected);
    }

    /// Regression test for a real data-destruction bug (T-200, found by an empirical `--in`==
    /// `--out` smoke-test probe of the real binary, not by inspection): the streaming
    /// (`iterations <= 1`) path used to open `--out` via `File::create` - truncating it - before
    /// finishing reading `--in`, so "encrypt this file in place" silently produced a 0-byte file
    /// (exit code 0, no error). Fixed via the same temp-file-then-rename discipline
    /// `run_secretstream_command` already used (`temp_path_beside`). Strumok is its own inverse
    /// (XOR keystream), so applying the same command twice in place must recover the plaintext.
    #[test]
    fn run_strumok_command_in_and_out_same_path_round_trips() {
        let dir = TempDir::new("strumok_same_path");
        let key = [0x11u8; 32];
        let iv = [0x22u8; 32];
        let plaintext = vec![b'A'; STRUMOK_STREAM_CHUNK_BYTES * 3 + 17]; // multi-chunk, unaligned
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("iv.bin"), iv).expect("write iv");
        std::fs::write(dir.file("data.bin"), &plaintext).expect("write input");

        let args = StrumokArgs {
            variant: HashBits::B256,
            key_path: dir.file("key.bin"),
            iv_path: dir.file("iv.bin"),
            in_path: dir.file("data.bin"),
            out_path: dir.file("data.bin"),
            iterations: 1,
            raw_schedule: false,
            force: true,
        };
        run_strumok_command(&args).expect("in-place apply should succeed");
        let after_first = std::fs::read(dir.file("data.bin")).expect("read");
        assert_eq!(
            after_first.len(),
            plaintext.len(),
            "output must not be truncated/destroyed"
        );
        assert_ne!(after_first, plaintext, "must actually be keystream-applied");

        run_strumok_command(&args).expect("second in-place apply should succeed");
        assert_eq!(
            std::fs::read(dir.file("data.bin")).expect("read"),
            plaintext,
            "applying the keystream twice must recover the original plaintext"
        );

        assert_eq!(
            std::fs::read_dir(&dir.0).expect("list dir").count(),
            3,
            "no leftover temp file after a successful run (only key, iv, data)"
        );
    }

    // T-108: `--help`/`-h` handling. These call the public `run()` dispatcher directly (not just
    // the parser/runner functions) since the help check happens in `run()` itself, before any
    // `parse_*_args` call - a missing required flag alongside `--help` must still print help and
    // succeed, not fail on the missing flag.

    #[test]
    fn run_no_args_prints_top_level_help_and_succeeds() {
        assert!(run(&[]).is_ok());
    }

    #[test]
    fn run_top_level_help_flag_succeeds() {
        assert!(run(&["--help".to_string()]).is_ok());
        assert!(run(&["-h".to_string()]).is_ok());
    }

    #[test]
    fn run_version_flag_succeeds() {
        assert!(run(&["--version".to_string()]).is_ok());
        assert!(run(&["-V".to_string()]).is_ok());
    }

    #[test]
    fn help_texts_describe_formats_and_warn_on_raw_gcm_gmac() {
        assert!(TOP_LEVEL_HELP.contains("FILE FORMATS"));
        assert!(ENCRYPT_HELP.contains("OUTPUT FORMAT"));
        assert!(BOX_SEAL_HELP.contains("OUTPUT FORMAT"));
        assert!(KALYNA_GCM_HELP.contains("does not cover the nonce"));
        assert!(KALYNA_GCM_HELP.contains("An empty --in"));
        assert!(KALYNA_GMAC_HELP.contains("An empty --in is rejected"));
    }

    #[test]
    fn is_version_flag_matches_only_the_two_known_forms() {
        assert!(is_version_flag("--version"));
        assert!(is_version_flag("-V"));
        assert!(!is_version_flag("-v"));
        assert!(!is_version_flag("version"));
    }

    #[test]
    fn run_unknown_command_is_still_an_error() {
        assert_eq!(
            run(&["bogus".to_string()]),
            Err(CliError::UnknownCommand {
                command: "bogus".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn run_per_command_help_succeeds_without_other_required_flags() {
        for command in [
            "keygen",
            "encrypt",
            "decrypt",
            "hash",
            "sign-keygen",
            "sign-pubkey",
            "sign",
            "verify",
            "hazmat",
        ] {
            assert!(
                run(&[command.to_string(), "--help".to_string()]).is_ok(),
                "{command} --help should succeed"
            );
        }
    }

    #[test]
    fn run_kalyna_subcommand_help_succeeds_before_and_after_encrypt_decrypt() {
        assert!(run(&[
            "hazmat".to_string(),
            "kalyna-block".to_string(),
            "--help".to_string()
        ])
        .is_ok());
        assert!(run(&[
            "hazmat".to_string(),
            "kalyna-block".to_string(),
            "encrypt".to_string(),
            "--help".to_string()
        ])
        .is_ok());
        assert!(run(&[
            "hazmat".to_string(),
            "kalyna-ccm".to_string(),
            "decrypt".to_string(),
            "-h".to_string()
        ])
        .is_ok());
    }

    #[test]
    fn run_help_flag_takes_priority_over_missing_required_flags() {
        // `--key k` alone is missing --in/--out, which would normally error - --help must still
        // win and print help instead of surfacing that MissingFlag error.
        assert!(run(&[
            "hazmat".to_string(),
            "kalyna-block".to_string(),
            "encrypt".to_string(),
            "--key".to_string(),
            "k".to_string(),
            "--help".to_string()
        ])
        .is_ok());
    }

    #[test]
    fn help_text_falls_back_to_top_level_only_for_an_unrecognized_name() {
        // Not a behavior a real caller can trigger through `run()` (every call site passes a
        // literal it just matched), but documents the fallback explicitly rather than leaving it
        // an untested assumption.
        assert_eq!(help_text("not-a-real-command"), TOP_LEVEL_HELP);
        for c in COMMANDS.iter().chain(HAZMAT_COMMANDS) {
            assert_eq!(help_text(c.name), c.help, "{}", c.name);
        }
    }

    // --- kalyna-gcm (T-120/D-71) ---

    #[test]
    fn run_gcm_command_round_trip_matches_dstu_core_directly() {
        let dir = TempDir::new("kalyna_gcm");
        let key = [0x11u8; 16];
        let aad = b"header".to_vec();
        let plaintext = b"a message of any length, unlike kalyna-ccm".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("aad.bin"), &aad).expect("write aad");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = GcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: Some(dir.file("aad.bin")),
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        run_gcm_command(false, &encrypt_args).expect("encrypt should succeed");

        let generated_nonce = std::fs::read(dir.file("nonce.bin")).expect("read generated nonce");
        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&generated_nonce);
        let expected_cipher = Kalyna128_128Gcm::new(&key);
        let mut expected_ct = vec![0u8; plaintext.len()];
        let expected_tag = expected_cipher
            .encrypt(&nonce_arr, &aad, &plaintext, &mut expected_ct)
            .expect("direct encrypt with the generated nonce should succeed");
        assert_eq!(
            std::fs::read(dir.file("ct.bin")).expect("read"),
            expected_ct
        );
        assert_eq!(
            std::fs::read(dir.file("tag.bin")).expect("read"),
            expected_tag.to_vec()
        );

        let decrypt_args = GcmArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        run_gcm_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(std::fs::read(dir.file("pt.bin")).expect("read"), plaintext);
    }

    #[test]
    fn run_gcm_command_iterations_greater_than_one_still_decrypts_correctly() {
        // "Correctness" for the benchmark loop itself: repeating encrypt N times over the same
        // nonce/plaintext must still leave a valid, decryptable final ciphertext/tag on disk -
        // not just "doesn't crash". `run_gcm_command`'s loop re-encrypts the same plaintext under
        // the same (call-local) nonce every iteration, so the final result is deterministic and
        // must round-trip through `decrypt` exactly like the `iterations: 1` case does.
        let dir = TempDir::new("kalyna_gcm_iterations");
        let key = [0x22u8; 32];
        let plaintext = b"benchmark me a few times".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = GcmArgs {
            variant: KalynaVariant::K256_256,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 5,
            force: false,
        };
        run_gcm_command(false, &encrypt_args).expect("iterated encrypt should succeed");

        let decrypt_args = GcmArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            iterations: 1,
            ..encrypt_args
        };
        run_gcm_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(std::fs::read(dir.file("pt.bin")).expect("read"), plaintext);
    }

    #[test]
    fn run_gcm_command_decrypt_rejects_tampered_ciphertext_without_writing_out() {
        let dir = TempDir::new("kalyna_gcm_tamper");
        let key = [0x33u8; 16];
        let plaintext = b"do not trust me either".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &plaintext).expect("write input");

        let encrypt_args = GcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        run_gcm_command(false, &encrypt_args).expect("encrypt should succeed");

        let mut tampered = std::fs::read(dir.file("ct.bin")).expect("read ciphertext");
        tampered[0] ^= 0x01;
        std::fs::write(dir.file("ct.bin"), &tampered).expect("write tampered ciphertext");

        let decrypt_args = GcmArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        let result = run_gcm_command(true, &decrypt_args);
        assert_eq!(result, Err(CliError::GcmVerifyFailed));
        assert!(!dir.file("pt.bin").exists());
    }

    /// "Fool" test (T-234/D-207): DSTU 7624:2014 §12.1 needs `|O| + |M| >= 1`; with no `--aad`
    /// and an empty `--in` the tag would be the GHASH key itself, so the command refuses.
    #[test]
    fn run_gcm_command_empty_aad_and_input_is_rejected() {
        let dir = TempDir::new("gcm_empty");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("in.bin"), []).expect("write empty input");
        let args = GcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_gcm_command(false, &args),
            Err(CliError::EmptyInput("kalyna-gcm"))
        );
        assert!(!dir.file("tag.bin").exists());
    }

    /// Same rule for `kalyna-gmac` (§12.1/§12.5): an empty message would yield the GHASH key.
    #[test]
    fn run_gmac_command_empty_input_is_rejected() {
        let dir = TempDir::new("gmac_empty");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("in.bin"), []).expect("write empty input");
        let args = GmacArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: Some(dir.file("tag.bin")),
            tag_path: None,
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_gmac_command(false, &args),
            Err(CliError::EmptyInput("kalyna-gmac"))
        );
        assert!(!dir.file("tag.bin").exists());
    }

    #[test]
    fn run_gcm_command_wrong_key_length_is_rejected() {
        let dir = TempDir::new("gcm_wrong_key_len");
        std::fs::write(dir.file("key.bin"), [0u8; 15]).expect("write short key"); // K128_128 wants 16
        std::fs::write(dir.file("in.bin"), b"data").expect("write input");

        let args = GcmArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            nonce_path: dir.file("nonce.bin"),
            aad_path: None,
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            tag_path: dir.file("tag.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_gcm_command(false, &args),
            Err(CliError::WrongLength {
                what: LengthOf::Key,
                expected: 16,
                actual: 15,
            })
        );
        assert!(!dir.file("out.bin").exists());
    }

    // --- kalyna-gmac (T-120/D-71) ---

    #[test]
    fn run_gmac_command_round_trip_matches_dstu_core_directly() {
        let dir = TempDir::new("kalyna_gmac");
        let key = [0x66u8; 16];
        let message = b"authenticate me, no nonce needed".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &message).expect("write message");

        let compute_args = GmacArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: Some(dir.file("tag.bin")),
            tag_path: None,
            iterations: 1,
            force: false,
        };
        run_gmac_command(false, &compute_args).expect("compute should succeed");

        let expected_tag = Kalyna128_128Gmac::mac(&key, &message).expect("non-empty message");
        assert_eq!(
            std::fs::read(dir.file("tag.bin")).expect("read"),
            expected_tag.to_vec()
        );

        let verify_args = GmacArgs {
            out_path: None,
            tag_path: Some(dir.file("tag.bin")),
            ..compute_args
        };
        run_gmac_command(true, &verify_args).expect("verify should succeed against its own tag");
    }

    #[test]
    fn run_gmac_command_verify_rejects_tampered_tag() {
        let dir = TempDir::new("kalyna_gmac_tamper");
        let key = [0x77u8; 16];
        let message = b"do not forge me either".to_vec();
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), &message).expect("write message");

        let mut tag = Kalyna128_128Gmac::mac(&key, &message).expect("non-empty message");
        tag[0] ^= 0x01;
        std::fs::write(dir.file("tag.bin"), tag).expect("write tampered tag");

        let verify_args = GmacArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: None,
            tag_path: Some(dir.file("tag.bin")),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_gmac_command(true, &verify_args),
            Err(CliError::GmacVerifyFailed)
        );
    }

    // --- kalyna-kw (T-120/D-71) ---

    #[test]
    fn run_kw_command_round_trip_matches_dstu_core_directly() {
        let dir = TempDir::new("kalyna_kw");
        let key = [0x88u8; 16];
        let key_material = [0x99u8; 32]; // 2 blocks, block-aligned
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), key_material).expect("write key material");

        let wrap_args = KwArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("wrapped.bin"),
            iterations: 1,
            force: false,
        };
        run_kw_command(false, &wrap_args).expect("wrap should succeed");

        let mut expected_wrapped = [0u8; 48];
        Kalyna128_128Kw::wrap(&key, &key_material, &mut expected_wrapped)
            .expect("direct wrap should succeed");
        assert_eq!(
            std::fs::read(dir.file("wrapped.bin")).expect("read"),
            expected_wrapped.to_vec()
        );

        let unwrap_args = KwArgs {
            in_path: dir.file("wrapped.bin"),
            out_path: dir.file("unwrapped.bin"),
            ..wrap_args
        };
        run_kw_command(true, &unwrap_args).expect("unwrap should succeed");
        assert_eq!(
            std::fs::read(dir.file("unwrapped.bin")).expect("read"),
            key_material.to_vec()
        );
    }

    #[test]
    fn run_kw_command_unwrap_rejects_tampered_wrapped_blob() {
        let dir = TempDir::new("kalyna_kw_tamper");
        let key = [0xAAu8; 16];
        let key_material = [0xBBu8; 16];
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("in.bin"), key_material).expect("write key material");

        let wrap_args = KwArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("wrapped.bin"),
            iterations: 1,
            force: false,
        };
        run_kw_command(false, &wrap_args).expect("wrap should succeed");

        let mut tampered = std::fs::read(dir.file("wrapped.bin")).expect("read wrapped");
        tampered[0] ^= 0x01;
        std::fs::write(dir.file("wrapped.bin"), &tampered).expect("write tampered blob");

        let unwrap_args = KwArgs {
            in_path: dir.file("wrapped.bin"),
            out_path: dir.file("unwrapped.bin"),
            ..wrap_args
        };
        let result = run_kw_command(true, &unwrap_args);
        assert!(
            result == Err(CliError::KwChecksumMismatch)
                || matches!(result, Err(CliError::KwInvalidLength)),
            "tampering must be rejected, got {result:?}"
        );
        assert!(!dir.file("unwrapped.bin").exists());
    }

    #[test]
    fn run_kw_command_non_block_aligned_input_is_rejected() {
        let dir = TempDir::new("kalyna_kw_misaligned");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("in.bin"), [0u8; 17]).expect("write misaligned key material"); // not a multiple of 16

        let args = KwArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(run_kw_command(false, &args), Err(CliError::KwInvalidLength));
        assert!(!dir.file("out.bin").exists());
    }

    // --- kalyna-xts (T-120/D-71) ---

    #[test]
    fn run_xts_command_round_trip_matches_dstu_core_directly() {
        let dir = TempDir::new("kalyna_xts");
        let key = [0xCCu8; 16];
        let tweak = [0xDDu8; 16];
        let sector = [0xEEu8; 40]; // not block-aligned - exercises ciphertext stealing
        std::fs::write(dir.file("key.bin"), key).expect("write key");
        std::fs::write(dir.file("tweak.bin"), tweak).expect("write tweak");
        std::fs::write(dir.file("in.bin"), sector).expect("write sector");

        let encrypt_args = XtsArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            tweak_path: dir.file("tweak.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("ct.bin"),
            iterations: 1,
            force: false,
        };
        run_xts_command(false, &encrypt_args).expect("encrypt should succeed");

        let cipher = Kalyna128_128Xts::new(&key);
        let mut expected = sector.to_vec();
        cipher
            .encrypt_in_place(&tweak, &mut expected)
            .expect("direct encrypt should succeed");
        assert_eq!(std::fs::read(dir.file("ct.bin")).expect("read"), expected);

        let decrypt_args = XtsArgs {
            in_path: dir.file("ct.bin"),
            out_path: dir.file("pt.bin"),
            ..encrypt_args
        };
        run_xts_command(true, &decrypt_args).expect("decrypt should succeed");
        assert_eq!(
            std::fs::read(dir.file("pt.bin")).expect("read"),
            sector.to_vec()
        );
    }

    #[test]
    fn run_xts_command_input_shorter_than_one_block_is_rejected() {
        // No rejection/tamper-tag test exists for XTS - by design, it is confidentiality-only
        // (see hazmat::kalyna_xts's module doc comment), so there is no tag to tamper with. This
        // is the one "fool" category that IS reachable: an input too short for even one block.
        let dir = TempDir::new("kalyna_xts_short");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("tweak.bin"), [0u8; 16]).expect("write tweak");
        std::fs::write(dir.file("in.bin"), [0u8; 8]).expect("write short sector"); // < 16-byte block

        let args = XtsArgs {
            variant: KalynaVariant::K128_128,
            key_path: dir.file("key.bin"),
            tweak_path: dir.file("tweak.bin"),
            in_path: dir.file("in.bin"),
            out_path: dir.file("out.bin"),
            iterations: 1,
            force: false,
        };
        assert_eq!(
            run_xts_command(false, &args),
            Err(CliError::XtsInvalidLength)
        );
        assert!(!dir.file("out.bin").exists());
    }

    // --- dispatch smoke tests for the five new commands (T-120/D-71) ---

    #[test]
    fn run_dispatches_all_five_new_kalyna_mode_commands_help() {
        for cmd in ["kalyna-gcm", "kalyna-gmac", "kalyna-kw", "kalyna-xts"] {
            assert!(
                run(&["hazmat".to_string(), cmd.to_string(), "--help".to_string()]).is_ok(),
                "{cmd} --help should succeed"
            );
        }
    }

    #[test]
    fn run_kalyna_gcm_dispatch_round_trips_through_the_top_level_command() {
        let dir = TempDir::new("dispatch_gcm");
        std::fs::write(dir.file("key.bin"), [0u8; 16]).expect("write key");
        std::fs::write(dir.file("in.bin"), b"dispatch me").expect("write input");

        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();
        let encrypt: Vec<String> = [
            "hazmat",
            "kalyna-gcm",
            "encrypt",
            "--variant",
            "128-128",
            "--key",
            &path(&dir.file("key.bin")),
            "--nonce",
            &path(&dir.file("nonce.bin")),
            "--in",
            &path(&dir.file("in.bin")),
            "--out",
            &path(&dir.file("ct.bin")),
            "--tag",
            &path(&dir.file("tag.bin")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&encrypt).expect("encrypt dispatch should succeed");

        let decrypt: Vec<String> = [
            "hazmat",
            "kalyna-gcm",
            "decrypt",
            "--variant",
            "128-128",
            "--key",
            &path(&dir.file("key.bin")),
            "--nonce",
            &path(&dir.file("nonce.bin")),
            "--in",
            &path(&dir.file("ct.bin")),
            "--out",
            &path(&dir.file("pt.bin")),
            "--tag",
            &path(&dir.file("tag.bin")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&decrypt).expect("decrypt dispatch should succeed");
        assert_eq!(
            std::fs::read(dir.file("pt.bin")).expect("read"),
            b"dispatch me".to_vec()
        );
    }

    #[test]
    fn run_unknown_subcommand_for_each_new_mode_is_rejected() {
        for cmd in ["kalyna-gcm", "kalyna-gmac", "kalyna-kw", "kalyna-xts"] {
            let result = run(&[
                "hazmat".to_string(),
                cmd.to_string(),
                "not-a-real-subcommand".to_string(),
            ]);
            assert!(
                matches!(result, Err(CliError::UnknownCommand { .. })),
                "{cmd} with an unknown subcommand should be rejected, got {result:?}"
            );
        }
    }

    // T-124: `sign-keygen`/`sign-pubkey`/`sign`/`verify` - a libsodium/misuse-resistant CLI over
    // `dstu_core::crypto_sign` (T-48/D-46, keypair generation T-122/D-72).

    #[test]
    fn parse_sign_keygen_args_happy_path() {
        let args = vec!["--out".to_string(), "signing.key".to_string()];
        assert_eq!(
            parse_sign_keygen_args(&args),
            Ok(SignKeygenArgs {
                out_path: PathBuf::from("signing.key"),
            })
        );
    }

    #[test]
    fn parse_sign_keygen_args_requires_out() {
        assert_eq!(
            parse_sign_keygen_args(&[]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_sign_keygen_args_rejects_unknown_flag() {
        assert_eq!(
            parse_sign_keygen_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn parse_sign_pubkey_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "signing.key".to_string(),
            "--out".to_string(),
            "verifying.key".to_string(),
        ];
        assert_eq!(
            parse_sign_pubkey_args(&args),
            Ok(SignPubkeyArgs {
                key_path: PathBuf::from("signing.key"),
                out_path: Sink::File(PathBuf::from("verifying.key")),
            })
        );
    }

    #[test]
    fn parse_sign_pubkey_args_requires_key_and_out() {
        assert_eq!(
            parse_sign_pubkey_args(&[]),
            Err(CliError::MissingFlag("key"))
        );
        assert_eq!(
            parse_sign_pubkey_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_sign_pubkey_args_rejects_unknown_flag() {
        assert_eq!(
            parse_sign_pubkey_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn parse_sign_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "signing.key".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--out".to_string(),
            "msg.sig".to_string(),
        ];
        assert_eq!(
            parse_sign_args(&args),
            Ok(SignArgs {
                key_path: PathBuf::from("signing.key"),
                in_path: Source::File(PathBuf::from("msg.bin")),
                out_path: Sink::File(PathBuf::from("msg.sig")),
                iterations: 1,
                force: false,
            })
        );
    }

    #[test]
    fn parse_sign_args_happy_path_with_iterations() {
        let args = vec![
            "--key".to_string(),
            "signing.key".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--out".to_string(),
            "msg.sig".to_string(),
            "--iterations".to_string(),
            "42".to_string(),
        ];
        let parsed = parse_sign_args(&args).expect("valid args should parse");
        assert_eq!(parsed.iterations, 42);
    }

    #[test]
    fn parse_sign_args_rejects_invalid_iterations() {
        assert_eq!(
            parse_sign_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
                "--out".to_string(),
                "o".to_string(),
                "--iterations".to_string(),
                "not-a-number".to_string(),
            ]),
            Err(CliError::InvalidIterations("not-a-number".to_string()))
        );
    }

    #[test]
    fn parse_sign_args_requires_all_of_key_in_out() {
        assert_eq!(parse_sign_args(&[]), Err(CliError::MissingFlag("key")));
        assert_eq!(
            parse_sign_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("in"))
        );
        assert_eq!(
            parse_sign_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
            ]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_sign_args_rejects_unknown_flag() {
        assert_eq!(
            parse_sign_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn parse_verify_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "verifying.key".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--sig".to_string(),
            "msg.sig".to_string(),
        ];
        assert_eq!(
            parse_verify_args(&args),
            Ok(VerifyArgs {
                key_path: PathBuf::from("verifying.key"),
                in_path: Source::File(PathBuf::from("msg.bin")),
                sig_path: PathBuf::from("msg.sig"),
                iterations: 1,
            })
        );
    }

    #[test]
    fn parse_verify_args_happy_path_with_iterations() {
        let args = vec![
            "--key".to_string(),
            "verifying.key".to_string(),
            "--in".to_string(),
            "msg.bin".to_string(),
            "--sig".to_string(),
            "msg.sig".to_string(),
            "--iterations".to_string(),
            "17".to_string(),
        ];
        let parsed = parse_verify_args(&args).expect("valid args should parse");
        assert_eq!(parsed.iterations, 17);
    }

    #[test]
    fn parse_verify_args_rejects_invalid_iterations() {
        assert_eq!(
            parse_verify_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
                "--sig".to_string(),
                "s".to_string(),
                "--iterations".to_string(),
                "nope".to_string(),
            ]),
            Err(CliError::InvalidIterations("nope".to_string()))
        );
    }

    #[test]
    fn parse_verify_args_requires_all_of_key_in_sig() {
        assert_eq!(parse_verify_args(&[]), Err(CliError::MissingFlag("key")));
        assert_eq!(
            parse_verify_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("in"))
        );
        assert_eq!(
            parse_verify_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
            ]),
            Err(CliError::MissingFlag("sig"))
        );
    }

    #[test]
    fn parse_verify_args_rejects_unknown_flag() {
        assert_eq!(
            parse_verify_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    /// Full golden path: `sign-keygen163` -> `sign-pubkey` -> `sign` -> `verify`, entirely through
    /// the CLI layer, matching how a real user would actually use this feature.
    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn sign_verify_golden_path_round_trips() {
        let dir = TempDir::new("sign_golden_path");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing.key"),
        })
        .expect("sign-keygen should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("verifying.key")),
        })
        .expect("sign-pubkey should succeed");
        std::fs::write(dir.file("msg.bin"), b"a real message to sign").expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed");

        let sig_bytes = std::fs::read(dir.file("msg.sig")).expect("read signature");
        assert_eq!(sig_bytes.len(), 42);
        let key_text = std::fs::read(dir.file("verifying.key")).expect("read verifying key");
        let key = decode_any(&key_text).expect("a typed key line");
        assert_eq!(
            (key.kind(), key.as_bytes().len()),
            (KeyKind::Sign163Public, 42)
        );

        run_verify_command(&VerifyArgs {
            key_path: dir.file("verifying.key"),
            in_path: Source::File(dir.file("msg.bin")),
            sig_path: dir.file("msg.sig"),
            iterations: 1,
        })
        .expect("verify should succeed on the real signature");
    }

    /// `m=257` sibling of `sign_verify_golden_path_round_trips`: `sign-keygen257` -> the same
    /// `sign-pubkey` -> `sign` -> `verify` commands (T-257) - proves each one's key-kind dispatch
    /// actually reaches the `crypto_sign257` path, not just that it compiles.
    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 257-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn sign_verify_golden_path_round_trips_m257() {
        let dir = TempDir::new("sign_golden_path_257");
        run_sign_keygen257_command(&SignKeygenArgs {
            out_path: dir.file("signing.key"),
        })
        .expect("sign-keygen257 should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("verifying.key")),
        })
        .expect("sign-pubkey should succeed on an m=257 key");
        std::fs::write(dir.file("msg.bin"), b"a real message to sign, m=257")
            .expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed on an m=257 key");

        let sig_bytes = std::fs::read(dir.file("msg.sig")).expect("read signature");
        assert_eq!(sig_bytes.len(), 66);
        let key_text = std::fs::read(dir.file("verifying.key")).expect("read verifying key");
        let key = decode_any(&key_text).expect("a typed key line");
        assert_eq!(
            (key.kind(), key.as_bytes().len()),
            (KeyKind::Sign257Public, 66)
        );

        run_verify_command(&VerifyArgs {
            key_path: dir.file("verifying.key"),
            in_path: Source::File(dir.file("msg.bin")),
            sig_path: dir.file("msg.sig"),
            iterations: 1,
        })
        .expect("verify should succeed on the real m=257 signature via the shared verify command");
    }

    /// An `m=257` signature checked against an `m=163` key (mismatched curve, both individually
    /// well-formed) must fail cleanly - `verify` dispatches purely on `--key`'s own tag, so a
    /// wrong-curve signature just fails length validation inside that branch, same as any other
    /// malformed signature. Not a downgrade risk (`docs/DECISIONS.md` D-186 Decision 2's concern):
    /// there is no code path where a weaker curve's signature is silently accepted as if it were
    /// the stronger one, because the two curves' signatures are different byte lengths (42 vs 66)
    /// and `verify` never tries to reinterpret one as the other.
    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn verify_rejects_m257_signature_against_m163_key() {
        let dir = TempDir::new("verify_cross_curve");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing163.key"),
        })
        .expect("sign-keygen should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing163.key"),
            out_path: Sink::File(dir.file("verifying163.key")),
        })
        .expect("sign-pubkey should succeed");
        run_sign_keygen257_command(&SignKeygenArgs {
            out_path: dir.file("signing257.key"),
        })
        .expect("sign-keygen257 should succeed");
        std::fs::write(dir.file("msg.bin"), b"cross-curve test message").expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing257.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig257")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed on an m=257 key");

        assert!(matches!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying163.key"), // m=163 key
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig257"), // m=257 signature, wrong length for m=163
                iterations: 1,
            }),
            Err(CliError::WrongLength {
                what: LengthOf::Signature,
                expected: 42,
                ..
            })
        ));
    }

    /// `--iterations > 1` is the D-34 benchmark path (T-150) - the signature it actually writes
    /// must still be the real, verifiable one, not a placeholder from the timed loop. Deterministic
    /// signing (D-46) means every iteration produces the identical signature anyway, but this
    /// checks the written output end-to-end through `verify`, not just that signing didn't panic.
    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn sign_verify_with_iterations_still_round_trips() {
        let dir = TempDir::new("sign_verify_iterations");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing.key"),
        })
        .expect("sign-keygen should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("verifying.key")),
        })
        .expect("sign-pubkey should succeed");
        std::fs::write(dir.file("msg.bin"), b"benchmarked message").expect("write message");

        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 25,
            force: false,
        })
        .expect("sign with iterations should succeed");

        run_verify_command(&VerifyArgs {
            key_path: dir.file("verifying.key"),
            in_path: Source::File(dir.file("msg.bin")),
            sig_path: dir.file("msg.sig"),
            iterations: 25,
        })
        .expect("verify with iterations should succeed on the real signature");
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn run_sign_command_matches_dstu_core_directly() {
        let dir = TempDir::new("sign_matches_dstu_core");
        let signing_key = dstu_core::crypto_sign::SigningKey::generate()
            .expect("OS CSPRNG available in test environment");
        write_typed_key(
            &dir.file("signing.key"),
            KeyKind::Sign163Secret,
            &signing_key.to_bytes()[..],
        );
        std::fs::write(dir.file("msg.bin"), b"cross-check me").expect("write message");

        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed");

        let expected = signing_key
            .sign(b"cross-check me")
            .expect("non-empty message")
            .to_bytes();
        let actual = std::fs::read(dir.file("msg.sig")).expect("read signature");
        assert_eq!(actual, expected);
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn run_sign_keygen163_command_produces_distinct_keys_each_call() {
        let dir = TempDir::new("sign_keygen_distinct");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("key1.bin"),
        })
        .expect("first sign-keygen should succeed");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("key2.bin"),
        })
        .expect("second sign-keygen should succeed");

        let key1 = std::fs::read(dir.file("key1.bin")).expect("read key1");
        let key2 = std::fs::read(dir.file("key2.bin")).expect("read key2");
        assert_ne!(
            key1, key2,
            "two sign-keygen calls must not produce the same key"
        );
    }

    #[test]
    fn run_sign_keygen163_command_directory_as_out_is_io_error_not_panic() {
        let dir = TempDir::new("sign_keygen_dir_out");
        std::fs::create_dir_all(dir.file("a_directory")).expect("create sub-directory");
        // OS-specific error, see run_keygen_command_directory_as_out_is_io_error_not_panic.
        let result = run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("a_directory"),
        });
        #[cfg(unix)]
        assert!(matches!(result, Err(CliError::KeyFileExists(_))));
        #[cfg(not(unix))]
        assert!(matches!(result, Err(CliError::Io { .. })));
    }

    #[test]
    fn run_sign_pubkey_command_directory_as_out_is_io_error_not_panic() {
        let dir = TempDir::new("sign_pubkey_dir_out");
        std::fs::create_dir_all(dir.file("a_directory")).expect("create sub-directory");
        write_typed_key(
            &dir.file("signing.key"),
            KeyKind::Sign163Secret,
            &small_signing_key(0x11),
        );
        // Written like a keygen since T-258 (D-214), so the same OS-specific error.
        let result = run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("a_directory")),
        });
        #[cfg(unix)]
        assert!(matches!(result, Err(CliError::KeyFileExists(_))));
        #[cfg(not(unix))]
        assert!(matches!(result, Err(CliError::Io { .. })));
    }

    #[test]
    fn run_sign_pubkey_command_raw_key_file_is_rejected() {
        let dir = TempDir::new("sign_pubkey_wrong_len");
        std::fs::write(dir.file("signing.key"), [0x11u8; 20]).expect("write short key");
        assert_eq!(
            run_sign_pubkey_command(&SignPubkeyArgs {
                key_path: dir.file("signing.key"),
                out_path: Sink::File(dir.file("verifying.key")),
            }),
            Err(CliError::KeyFileNotTyped(dir.file("signing.key")))
        );
    }

    #[test]
    fn run_sign_command_raw_key_file_is_rejected() {
        let dir = TempDir::new("sign_wrong_len");
        std::fs::write(dir.file("signing.key"), [0x11u8; 20]).expect("write short key");
        std::fs::write(dir.file("msg.bin"), b"hello").expect("write message");
        assert_eq!(
            run_sign_command(&SignArgs {
                key_path: dir.file("signing.key"),
                in_path: Source::File(dir.file("msg.bin")),
                out_path: Sink::File(dir.file("msg.sig")),
                iterations: 1,
                force: false,
            }),
            Err(CliError::KeyFileNotTyped(dir.file("signing.key")))
        );
    }

    /// A zero scalar is the right length (21 bytes) but not a valid private key - a distinct
    /// misuse case from the wrong-length one above, and one only `SignKeyInvalid` (not
    /// `WrongLength`) can report.
    #[test]
    fn run_sign_command_zero_key_is_rejected() {
        let dir = TempDir::new("sign_zero_key");
        write_typed_key(&dir.file("signing.key"), KeyKind::Sign163Secret, &[0u8; 21]);
        std::fs::write(dir.file("msg.bin"), b"hello").expect("write message");
        assert_eq!(
            run_sign_command(&SignArgs {
                key_path: dir.file("signing.key"),
                in_path: Source::File(dir.file("msg.bin")),
                out_path: Sink::File(dir.file("msg.sig")),
                iterations: 1,
                force: false,
            }),
            Err(CliError::SignKeyInvalid)
        );
    }

    #[test]
    fn run_sign_command_nonexistent_input_is_io_error_not_panic() {
        let dir = TempDir::new("sign_missing_in");
        write_typed_key(
            &dir.file("signing.key"),
            KeyKind::Sign163Secret,
            &small_signing_key(0x11),
        );
        assert!(matches!(
            run_sign_command(&SignArgs {
                key_path: dir.file("signing.key"),
                in_path: Source::File(dir.file("does_not_exist.bin")),
                out_path: Sink::File(dir.file("msg.sig")),
                iterations: 1,
                force: false,
            }),
            Err(CliError::Io { .. })
        ));
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn run_verify_command_rejects_tampered_message() {
        let dir = TempDir::new("verify_tampered_message");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing.key"),
        })
        .expect("sign-keygen should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("verifying.key")),
        })
        .expect("sign-pubkey should succeed");
        std::fs::write(dir.file("msg.bin"), b"original message").expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed");

        std::fs::write(dir.file("msg.bin"), b"tampered message").expect("tamper the message");
        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::SignVerifyFailed)
        );
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn run_verify_command_rejects_tampered_signature() {
        let dir = TempDir::new("verify_tampered_sig");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing.key"),
        })
        .expect("sign-keygen should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing.key"),
            out_path: Sink::File(dir.file("verifying.key")),
        })
        .expect("sign-pubkey should succeed");
        std::fs::write(dir.file("msg.bin"), b"a message").expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign should succeed");

        let mut sig = std::fs::read(dir.file("msg.sig")).expect("read signature");
        sig[41] ^= 1;
        std::fs::write(dir.file("msg.sig"), &sig).expect("tamper the signature");

        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::SignVerifyFailed)
        );
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn run_verify_command_rejects_wrong_key() {
        let dir = TempDir::new("verify_wrong_key");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing_a.key"),
        })
        .expect("sign-keygen a should succeed");
        run_sign_keygen163_command(&SignKeygenArgs {
            out_path: dir.file("signing_b.key"),
        })
        .expect("sign-keygen b should succeed");
        run_sign_pubkey_command(&SignPubkeyArgs {
            key_path: dir.file("signing_b.key"),
            out_path: Sink::File(dir.file("verifying_b.key")),
        })
        .expect("sign-pubkey b should succeed");
        std::fs::write(dir.file("msg.bin"), b"a message").expect("write message");
        run_sign_command(&SignArgs {
            key_path: dir.file("signing_a.key"),
            in_path: Source::File(dir.file("msg.bin")),
            out_path: Sink::File(dir.file("msg.sig")),
            iterations: 1,
            force: false,
        })
        .expect("sign with key a should succeed");

        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying_b.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::SignVerifyFailed)
        );
    }

    #[test]
    fn run_verify_command_raw_key_file_is_rejected() {
        let dir = TempDir::new("verify_wrong_key_len");
        let mut key = vec![dstu_core::crypto_sign::CurveId::M163.to_byte()];
        key.extend_from_slice(&[0x11u8; 41]); // one short of the 42 bytes m=163 needs
        std::fs::write(dir.file("verifying.key"), &key).expect("write short key");
        std::fs::write(dir.file("msg.bin"), b"hello").expect("write message");
        std::fs::write(dir.file("msg.sig"), [0x22u8; 42]).expect("write signature");
        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::KeyFileNotTyped(dir.file("verifying.key")))
        );
    }

    #[test]
    fn run_verify_command_rejects_a_signing_key_by_kind() {
        let dir = TempDir::new("verify_signing_key");
        let signing = keyfile::encode(KeyKind::Sign163Secret, &small_signing_key(0x11));
        std::fs::write(dir.file("verifying.key"), signing.as_slice()).expect("write key");
        std::fs::write(dir.file("msg.bin"), b"hello").expect("write message");
        std::fs::write(dir.file("msg.sig"), [0x22u8; 42]).expect("write signature");
        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::KeyKindMismatch {
                path: dir.file("verifying.key"),
                command: "verify",
                found: KeyKind::Sign163Secret,
                expected: &[
                    KeyKind::Sign257Public,
                    KeyKind::Sign431Public,
                    KeyKind::Sign163Public,
                ],
            })
        );
    }

    #[test]
    fn run_verify_command_wrong_signature_length_is_rejected() {
        let dir = TempDir::new("verify_wrong_sig_len");
        write_typed_key(
            &dir.file("verifying.key"),
            KeyKind::Sign163Public,
            &[0x11u8; 42],
        );
        std::fs::write(dir.file("msg.bin"), b"hello").expect("write message");
        std::fs::write(dir.file("msg.sig"), [0x22u8; 41]).expect("write short signature");
        assert_eq!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("msg.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::WrongLength {
                what: LengthOf::Signature,
                expected: 42,
                actual: 41,
            })
        );
    }

    #[test]
    fn run_verify_command_nonexistent_input_is_io_error_not_panic() {
        let dir = TempDir::new("verify_missing_in");
        write_typed_key(
            &dir.file("verifying.key"),
            KeyKind::Sign163Public,
            &[0x11u8; 42],
        );
        std::fs::write(dir.file("msg.sig"), [0x22u8; 42]).expect("write signature");
        assert!(matches!(
            run_verify_command(&VerifyArgs {
                key_path: dir.file("verifying.key"),
                in_path: Source::File(dir.file("does_not_exist.bin")),
                sig_path: dir.file("msg.sig"),
                iterations: 1,
            }),
            Err(CliError::Io { .. })
        ));
    }

    #[test]
    fn parse_box_keygen_args_happy_path() {
        let args = vec!["--out".to_string(), "box.key".to_string()];
        assert_eq!(
            parse_box_keygen_args(&args),
            Ok(BoxKeygenArgs {
                out_path: PathBuf::from("box.key"),
            })
        );
    }

    #[test]
    fn parse_box_keygen_args_requires_out() {
        assert_eq!(
            parse_box_keygen_args(&[]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_box_pubkey_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "box.key".to_string(),
            "--out".to_string(),
            "box.pub".to_string(),
        ];
        assert_eq!(
            parse_box_pubkey_args(&args),
            Ok(BoxPubkeyArgs {
                key_path: PathBuf::from("box.key"),
                out_path: Sink::File(PathBuf::from("box.pub")),
            })
        );
    }

    #[test]
    fn parse_box_pubkey_args_requires_all_of_key_out() {
        assert_eq!(
            parse_box_pubkey_args(&[]),
            Err(CliError::MissingFlag("key"))
        );
        assert_eq!(
            parse_box_pubkey_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_box_seal_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "recipient.pub".to_string(),
            "--in".to_string(),
            "msg.txt".to_string(),
            "--out".to_string(),
            "msg.box".to_string(),
        ];
        assert_eq!(
            parse_box_seal_args(&args),
            Ok(BoxSealArgs {
                key_path: PathBuf::from("recipient.pub"),
                in_path: Source::File(PathBuf::from("msg.txt")),
                out_path: Sink::File(PathBuf::from("msg.box")),
                iterations: 1,
                force: false,
            })
        );
    }

    #[test]
    fn parse_box_seal_args_happy_path_with_iterations() {
        let args = vec![
            "--key".to_string(),
            "recipient.pub".to_string(),
            "--in".to_string(),
            "msg.txt".to_string(),
            "--out".to_string(),
            "msg.box".to_string(),
            "--iterations".to_string(),
            "17".to_string(),
        ];
        let parsed = parse_box_seal_args(&args).expect("valid args should parse");
        assert_eq!(parsed.iterations, 17);
    }

    #[test]
    fn parse_box_seal_args_rejects_invalid_iterations() {
        assert_eq!(
            parse_box_seal_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
                "--out".to_string(),
                "o".to_string(),
                "--iterations".to_string(),
                "nope".to_string(),
            ]),
            Err(CliError::InvalidIterations("nope".to_string()))
        );
    }

    #[test]
    fn parse_box_seal_args_requires_all_of_key_in_out() {
        assert_eq!(parse_box_seal_args(&[]), Err(CliError::MissingFlag("key")));
        assert_eq!(
            parse_box_seal_args(&["--key".to_string(), "k".to_string()]),
            Err(CliError::MissingFlag("in"))
        );
        assert_eq!(
            parse_box_seal_args(&[
                "--key".to_string(),
                "k".to_string(),
                "--in".to_string(),
                "i".to_string(),
            ]),
            Err(CliError::MissingFlag("out"))
        );
    }

    #[test]
    fn parse_box_seal_args_rejects_unknown_flag() {
        assert_eq!(
            parse_box_seal_args(&["--variant".to_string(), "256".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--variant".to_string(),
                suggestion: None,
            })
        );
    }

    #[test]
    fn parse_box_open_args_happy_path() {
        let args = vec![
            "--key".to_string(),
            "box.key".to_string(),
            "--in".to_string(),
            "msg.box".to_string(),
            "--out".to_string(),
            "msg.txt".to_string(),
        ];
        assert_eq!(
            parse_box_open_args(&args),
            Ok(BoxOpenArgs {
                key_path: PathBuf::from("box.key"),
                in_path: Source::File(PathBuf::from("msg.box")),
                out_path: Sink::File(PathBuf::from("msg.txt")),
                iterations: 1,
                force: false,
            })
        );
    }

    #[test]
    fn parse_box_open_args_requires_all_of_key_in_out() {
        assert_eq!(parse_box_open_args(&[]), Err(CliError::MissingFlag("key")));
    }

    /// Full golden path: `box-keygen` -> `box-pubkey` -> `box-seal` -> `box-open`, entirely
    /// through the CLI layer, matching how a real user would actually use this feature.
    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn box_seal_open_golden_path_round_trips() {
        let dir = TempDir::new("box_golden_path");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen should succeed");
        run_box_pubkey_command(&BoxPubkeyArgs {
            key_path: dir.file("box.key"),
            out_path: Sink::File(dir.file("box.pub")),
        })
        .expect("box-pubkey should succeed");
        std::fs::write(dir.file("msg.txt"), b"a message for the recipient only")
            .expect("write message");

        run_box_seal_command(&BoxSealArgs {
            key_path: dir.file("box.pub"),
            in_path: Source::File(dir.file("msg.txt")),
            out_path: Sink::File(dir.file("msg.box")),
            iterations: 1,
            force: false,
        })
        .expect("box-seal should succeed");

        let sealed_bytes = std::fs::read(dir.file("msg.box")).expect("read sealed output");
        // version + KEM + stream version + header + record head + message + tag (T-265, D-239)
        assert_eq!(sealed_bytes.len(), 1 + 128 + 1 + 32 + 5 + 32 + 16);
        assert_eq!(sealed_bytes[0], dstu_core::crypto_box::FORMAT_VERSION);
        let pub_text = std::fs::read(dir.file("box.pub")).expect("read public key");
        assert_eq!(
            decode_any(&pub_text).map(|key| key.kind()),
            Ok(KeyKind::Box256Public)
        );

        run_box_open_command(&BoxOpenArgs {
            key_path: dir.file("box.key"),
            in_path: Source::File(dir.file("msg.box")),
            out_path: Sink::File(dir.file("msg.out")),
            iterations: 1,
            force: false,
        })
        .expect("box-open should succeed on the real sealed output");

        let opened = std::fs::read(dir.file("msg.out")).expect("read opened output");
        assert_eq!(opened, b"a message for the recipient only");
    }

    /// `--iterations > 1` is the D-34/T-179 benchmark path - the sealed/opened output it actually
    /// writes must still be the real, round-trippable one, not a placeholder from the timed loop.
    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn box_seal_open_with_iterations_still_round_trips() {
        let dir = TempDir::new("box_iterations");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen should succeed");
        run_box_pubkey_command(&BoxPubkeyArgs {
            key_path: dir.file("box.key"),
            out_path: Sink::File(dir.file("box.pub")),
        })
        .expect("box-pubkey should succeed");
        std::fs::write(dir.file("msg.txt"), b"benchmarked message").expect("write message");

        run_box_seal_command(&BoxSealArgs {
            key_path: dir.file("box.pub"),
            in_path: Source::File(dir.file("msg.txt")),
            out_path: Sink::File(dir.file("msg.box")),
            iterations: 5,
            force: false,
        })
        .expect("box-seal with iterations should succeed");

        run_box_open_command(&BoxOpenArgs {
            key_path: dir.file("box.key"),
            in_path: Source::File(dir.file("msg.box")),
            out_path: Sink::File(dir.file("msg.out")),
            iterations: 5,
            force: false,
        })
        .expect("box-open with iterations should succeed on the real sealed output");

        let opened = std::fs::read(dir.file("msg.out")).expect("read opened output");
        assert_eq!(opened, b"benchmarked message");
    }

    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn run_box_open_command_rejects_wrong_secret_key() {
        let dir = TempDir::new("box_wrong_key");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen should succeed");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("other.key"),
        })
        .expect("box-keygen should succeed");
        run_box_pubkey_command(&BoxPubkeyArgs {
            key_path: dir.file("box.key"),
            out_path: Sink::File(dir.file("box.pub")),
        })
        .expect("box-pubkey should succeed");
        std::fs::write(dir.file("msg.txt"), b"secret").expect("write message");
        run_box_seal_command(&BoxSealArgs {
            key_path: dir.file("box.pub"),
            in_path: Source::File(dir.file("msg.txt")),
            out_path: Sink::File(dir.file("msg.box")),
            iterations: 1,
            force: false,
        })
        .expect("box-seal should succeed");

        assert_eq!(
            run_box_open_command(&BoxOpenArgs {
                key_path: dir.file("other.key"),
                in_path: Source::File(dir.file("msg.box")),
                out_path: Sink::File(dir.file("msg.out")),
                iterations: 1,
                force: false,
            }),
            Err(CliError::BoxOpenFailed("l(p)=256"))
        );
        assert!(!CliError::BoxOpenFailed("l(p)=256")
            .to_string()
            .contains("  "));
    }

    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn run_box_open_command_rejects_tampered_sealed_file() {
        let dir = TempDir::new("box_tampered");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen should succeed");
        run_box_pubkey_command(&BoxPubkeyArgs {
            key_path: dir.file("box.key"),
            out_path: Sink::File(dir.file("box.pub")),
        })
        .expect("box-pubkey should succeed");
        std::fs::write(dir.file("msg.txt"), b"secret").expect("write message");
        run_box_seal_command(&BoxSealArgs {
            key_path: dir.file("box.pub"),
            in_path: Source::File(dir.file("msg.txt")),
            out_path: Sink::File(dir.file("msg.box")),
            iterations: 1,
            force: false,
        })
        .expect("box-seal should succeed");

        let mut sealed = std::fs::read(dir.file("msg.box")).expect("read sealed output");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;
        std::fs::write(dir.file("msg.box"), &sealed).expect("write tampered output");

        assert_eq!(
            run_box_open_command(&BoxOpenArgs {
                key_path: dir.file("box.key"),
                in_path: Source::File(dir.file("msg.box")),
                out_path: Sink::File(dir.file("msg.out")),
                iterations: 1,
                force: false,
            }),
            Err(CliError::BoxOpenFailed("l(p)=256"))
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "box-keygen and each key load cost a full scalar multiplication since T-287"
    )]
    fn run_box_open_command_truncated_input_is_rejected() {
        let dir = TempDir::new("box_truncated");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen should succeed");
        let open = |bytes: &[u8]| {
            std::fs::write(dir.file("msg.box"), bytes).expect("write short input");
            run_box_open_command(&BoxOpenArgs {
                key_path: dir.file("box.key"),
                in_path: Source::File(dir.file("msg.box")),
                out_path: Sink::File(dir.file("msg.out")),
                iterations: 1,
                force: false,
            })
        };
        let mut short = [0u8; 10];
        short[0] = dstu_core::crypto_box::FORMAT_VERSION;
        assert_eq!(open(&short), Err(CliError::BoxOpenTruncated("l(p)=256")));
        assert_eq!(open(&[]), Err(CliError::BoxOpenTruncated("l(p)=256")));
        assert_eq!(open(&[0u8; 10]), Err(CliError::BoxOpenUnsupportedVersion));
        assert!(!dir.file("msg.out").exists());
    }

    /// T-310 (D-239 addendum): a file the real uacrypt 0.6.0 binary sealed (format 2) is an
    /// unsupported version and leaves no output; the shared fixture also pins the key-file line.
    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn box_open_refuses_a_uacrypt_0_6_0_file() {
        const LEGACY: &str = include_str!("../../dstu-core/tests/vectors/box/legacy_v2.json");
        let field = |key: &str| {
            let pattern = format!("\"{key}\": \"");
            let start = LEGACY.find(&pattern).expect("field") + pattern.len();
            &LEGACY[start..start + LEGACY[start..].find('"').expect("end quote")]
        };
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        };
        let dir = TempDir::new("box_legacy_0_6_0");
        for (key_field, sealed_field) in [
            ("box256_secret_key_file", "box256_sealed_hex"),
            ("box512_secret_key_file", "box512_sealed_hex"),
        ] {
            std::fs::write(
                dir.file("box.key"),
                format!(
                    "{}
",
                    field(key_field)
                ),
            )
            .expect("write key");
            std::fs::write(dir.file("msg.box"), hex(field(sealed_field))).expect("write sealed");
            let _ = std::fs::remove_file(dir.file("msg.out"));
            assert_eq!(
                run_box_open_command(&BoxOpenArgs {
                    key_path: dir.file("box.key"),
                    in_path: Source::File(dir.file("msg.box")),
                    out_path: Sink::File(dir.file("msg.out")),
                    iterations: 1,
                    force: false,
                }),
                Err(CliError::BoxOpenUnsupportedVersion)
            );
            assert!(!dir.file("msg.out").exists(), "no output");
        }
    }

    /// T-265: a multi-record file round-trips, and a tampered record in the middle leaves no
    /// `--out` behind (D-65) even though earlier records verified.
    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn box_seal_open_streams_records_and_fails_closed_mid_stream() {
        let dir = TempDir::new("box_stream_records");
        run_box_keygen512_then_pubkey(&dir);
        let message: Vec<u8> = (0..3 * SECRETSTREAM_CHUNK_BYTES + 7)
            .map(|i| u8::try_from(i % 251).expect("byte"))
            .collect();
        std::fs::write(dir.file("msg.txt"), &message).expect("write message");
        run_box_seal_command(&BoxSealArgs {
            key_path: dir.file("box.pub"),
            in_path: Source::File(dir.file("msg.txt")),
            out_path: Sink::File(dir.file("msg.box")),
            iterations: 1,
            force: false,
        })
        .expect("box-seal");
        let sealed = std::fs::read(dir.file("msg.box")).expect("read sealed");
        assert_eq!(
            Some(sealed.len()),
            dstu_core::crypto_box512::sealed_len(message.len())
        );
        let open = || {
            run_box_open_command(&BoxOpenArgs {
                key_path: dir.file("box.key"),
                in_path: Source::File(dir.file("msg.box")),
                out_path: Sink::File(dir.file("msg.out")),
                iterations: 1,
                force: false,
            })
        };
        open().expect("box-open");
        assert_eq!(std::fs::read(dir.file("msg.out")).expect("read"), message);
        std::fs::remove_file(dir.file("msg.out")).expect("remove");

        let mut tampered = sealed.clone();
        let second_record = dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES
            + dstu_core::crypto_secretstream::MAX_RECORD_BYTES
            + 10;
        tampered[second_record] ^= 1;
        std::fs::write(dir.file("msg.box"), &tampered).expect("write tampered");
        assert_eq!(open(), Err(CliError::BoxOpenFailed("l(p)=512")));
        assert!(!dir.file("msg.out").exists(), "no partial output");

        std::fs::write(dir.file("msg.box"), &sealed[..sealed.len() - 1]).expect("write cut");
        assert_eq!(open(), Err(CliError::BoxOpenTruncated("l(p)=512")));
        assert!(!dir.file("msg.out").exists(), "no partial output");
    }

    fn run_box_keygen512_then_pubkey(dir: &TempDir) {
        run_box512_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("box.key"),
        })
        .expect("box-keygen512");
        run_box_pubkey_command(&BoxPubkeyArgs {
            key_path: dir.file("box.key"),
            out_path: Sink::File(dir.file("box.pub")),
        })
        .expect("box-pubkey");
    }

    #[test]
    fn run_box_pubkey_command_raw_key_file_is_rejected() {
        let dir = TempDir::new("box_pubkey_wrong_len");
        std::fs::write(dir.file("box.key"), [0x11u8; 31]).expect("write short key");
        assert_eq!(
            run_box_pubkey_command(&BoxPubkeyArgs {
                key_path: dir.file("box.key"),
                out_path: Sink::File(dir.file("box.pub")),
            }),
            Err(CliError::KeyFileNotTyped(dir.file("box.key")))
        );
    }

    #[test]
    fn run_box_pubkey_command_zero_key_is_rejected() {
        let dir = TempDir::new("box_pubkey_zero_key");
        write_typed_key(&dir.file("box.key"), KeyKind::Box256Secret, &[0u8; 32]);
        assert_eq!(
            run_box_pubkey_command(&BoxPubkeyArgs {
                key_path: dir.file("box.key"),
                out_path: Sink::File(dir.file("box.pub")),
            }),
            Err(CliError::BoxKeyInvalid)
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "box-keygen and each key load cost a full scalar multiplication since T-287"
    )]
    fn run_box256_keygen_command_produces_distinct_keys_each_call() {
        let dir = TempDir::new("box_keygen_distinct");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("key1.bin"),
        })
        .expect("first box-keygen should succeed");
        run_box256_keygen_command(&BoxKeygenArgs {
            out_path: dir.file("key2.bin"),
        })
        .expect("second box-keygen should succeed");

        let key1 = std::fs::read(dir.file("key1.bin")).expect("read key1");
        let key2 = std::fs::read(dir.file("key2.bin")).expect("read key2");
        assert_ne!(
            key1, key2,
            "two box-keygen calls must not produce the same key"
        );
    }

    #[cfg_attr(
        miri,
        ignore = "dstu9041's 256-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177"
    )]
    #[test]
    fn box_dispatch_through_top_level_run() {
        let dir = TempDir::new("box_dispatch");
        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();

        let keygen: Vec<String> = ["box-keygen", "--out", &path(&dir.file("box.key"))]
            .into_iter()
            .map(String::from)
            .collect();
        run(&keygen).expect("box-keygen dispatch should succeed");

        let pubkey: Vec<String> = [
            "box-pubkey",
            "--key",
            &path(&dir.file("box.key")),
            "--out",
            &path(&dir.file("box.pub")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&pubkey).expect("box-pubkey dispatch should succeed");

        std::fs::write(dir.file("msg.txt"), b"dispatch me").expect("write message");
        let seal: Vec<String> = [
            "box-seal",
            "--key",
            &path(&dir.file("box.pub")),
            "--in",
            &path(&dir.file("msg.txt")),
            "--out",
            &path(&dir.file("msg.box")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&seal).expect("box-seal dispatch should succeed");

        let open: Vec<String> = [
            "box-open",
            "--key",
            &path(&dir.file("box.key")),
            "--in",
            &path(&dir.file("msg.box")),
            "--out",
            &path(&dir.file("msg.out")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&open).expect("box-open dispatch should succeed");

        let opened = std::fs::read(dir.file("msg.out")).expect("read opened output");
        assert_eq!(opened, b"dispatch me");
    }

    #[cfg_attr(
        miri,
        ignore = "dstu9041's 512-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177/T-193"
    )]
    #[test]
    fn box512_dispatch_through_top_level_run() {
        let dir = TempDir::new("box512_dispatch");
        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();

        let keygen: Vec<String> = ["box-keygen512", "--out", &path(&dir.file("box.key"))]
            .into_iter()
            .map(String::from)
            .collect();
        run(&keygen).expect("box-keygen512 dispatch should succeed");

        let pubkey: Vec<String> = [
            "box-pubkey",
            "--key",
            &path(&dir.file("box.key")),
            "--out",
            &path(&dir.file("box.pub")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&pubkey).expect("box-pubkey dispatch should succeed on the other curve's key");

        std::fs::write(dir.file("msg.txt"), b"dispatch me 512").expect("write message");
        let seal: Vec<String> = [
            "box-seal",
            "--key",
            &path(&dir.file("box.pub")),
            "--in",
            &path(&dir.file("msg.txt")),
            "--out",
            &path(&dir.file("msg.box")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&seal).expect("box-seal dispatch should succeed on the other curve's key");

        let open: Vec<String> = [
            "box-open",
            "--key",
            &path(&dir.file("box.key")),
            "--in",
            &path(&dir.file("msg.box")),
            "--out",
            &path(&dir.file("msg.out")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&open).expect("box-open dispatch should succeed on the other curve's key");

        let opened = std::fs::read(dir.file("msg.out")).expect("read opened output");
        assert_eq!(opened, b"dispatch me 512");
    }

    #[cfg_attr(
        miri,
        ignore = "dstu9041's 384-iteration scalar-multiply ladders are too slow to interpret under Miri - see docs/TASKS.md T-100/T-177/T-297"
    )]
    #[test]
    fn box384_dispatch_through_top_level_run() {
        let dir = TempDir::new("box384_dispatch");
        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();

        let keygen: Vec<String> = ["box-keygen384", "--out", &path(&dir.file("box.key"))]
            .into_iter()
            .map(String::from)
            .collect();
        run(&keygen).expect("box-keygen384 dispatch should succeed");

        let pubkey: Vec<String> = [
            "box-pubkey",
            "--key",
            &path(&dir.file("box.key")),
            "--out",
            &path(&dir.file("box.pub")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&pubkey).expect("box-pubkey dispatch should succeed on the other curve's key");

        std::fs::write(dir.file("msg.txt"), b"dispatch me 384").expect("write message");
        let seal: Vec<String> = [
            "box-seal",
            "--key",
            &path(&dir.file("box.pub")),
            "--in",
            &path(&dir.file("msg.txt")),
            "--out",
            &path(&dir.file("msg.box")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&seal).expect("box-seal dispatch should succeed on the other curve's key");

        let open: Vec<String> = [
            "box-open",
            "--key",
            &path(&dir.file("box.key")),
            "--in",
            &path(&dir.file("msg.box")),
            "--out",
            &path(&dir.file("msg.out")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&open).expect("box-open dispatch should succeed on the other curve's key");

        let opened = std::fs::read(dir.file("msg.out")).expect("read opened output");
        assert_eq!(opened, b"dispatch me 384");
    }

    /// T-310: a format-2 byte (uacrypt 0.4-0.6) is an unsupported version with a key of every
    /// curve - refused from the first byte, not read whole first.
    #[cfg_attr(
        miri,
        ignore = "the box keygens and the key load cost a full scalar multiplication since T-287"
    )]
    #[test]
    fn box_open_of_a_format_2_file_is_unsupported() {
        let dir = TempDir::new("box_format_2_byte");
        let mut file = vec![2u8];
        file.extend_from_slice(&[0xAA; 400]);
        std::fs::write(dir.file("msg.box"), &file).expect("write");
        for keygen in [
            run_box256_keygen_command,
            run_box384_keygen_command,
            run_box512_keygen_command,
        ] {
            let _ = std::fs::remove_file(dir.file("box.key"));
            keygen(&BoxKeygenArgs {
                out_path: dir.file("box.key"),
            })
            .expect("box keygen");
            assert_eq!(
                run_box_open_command(&BoxOpenArgs {
                    key_path: dir.file("box.key"),
                    in_path: Source::File(dir.file("msg.box")),
                    out_path: Sink::File(dir.file("msg.out")),
                    iterations: 1,
                    force: false,
                }),
                Err(CliError::BoxOpenUnsupportedVersion)
            );
            assert!(!dir.file("msg.out").exists(), "no output");
        }
    }

    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 163-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn sign_verify_dispatch_through_top_level_run() {
        let dir = TempDir::new("sign_verify_dispatch");
        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();

        let keygen: Vec<String> = ["sign-keygen163", "--out", &path(&dir.file("signing.key"))]
            .into_iter()
            .map(String::from)
            .collect();
        run(&keygen).expect("sign-keygen dispatch should succeed");

        let pubkey: Vec<String> = [
            "sign-pubkey",
            "--key",
            &path(&dir.file("signing.key")),
            "--out",
            &path(&dir.file("verifying.key")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&pubkey).expect("sign-pubkey dispatch should succeed");

        std::fs::write(dir.file("msg.bin"), b"dispatch me").expect("write message");
        let sign: Vec<String> = [
            "sign",
            "--key",
            &path(&dir.file("signing.key")),
            "--in",
            &path(&dir.file("msg.bin")),
            "--out",
            &path(&dir.file("msg.sig")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&sign).expect("sign dispatch should succeed");

        let verify: Vec<String> = [
            "verify",
            "--key",
            &path(&dir.file("verifying.key")),
            "--in",
            &path(&dir.file("msg.bin")),
            "--sig",
            &path(&dir.file("msg.sig")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&verify).expect("verify dispatch should succeed on a real signature");
    }

    /// `m=257` sibling of `sign_verify_dispatch_through_top_level_run`, through `run()` itself
    /// (real command-line tokens, not the internal `run_*_command` functions directly) - proves
    /// `sign-keygen257` is reachable and that the *same* `sign-pubkey`/`sign`/`verify` tokens used
    /// for `m=163` above also handle an `m=257` key (T-257).
    #[cfg_attr(
        miri,
        ignore = "Point::scalar_multiply's 257-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
    )]
    #[test]
    fn sign_verify_dispatch_through_top_level_run_m257() {
        let dir = TempDir::new("sign_verify_dispatch_257");
        let path = |p: &std::path::Path| p.to_str().expect("valid utf-8 path").to_string();

        let keygen: Vec<String> = ["sign-keygen257", "--out", &path(&dir.file("signing.key"))]
            .into_iter()
            .map(String::from)
            .collect();
        run(&keygen).expect("sign-keygen257 dispatch should succeed");

        let pubkey: Vec<String> = [
            "sign-pubkey",
            "--key",
            &path(&dir.file("signing.key")),
            "--out",
            &path(&dir.file("verifying.key")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&pubkey).expect("sign-pubkey dispatch should succeed on the other curve's key");

        std::fs::write(dir.file("msg.bin"), b"dispatch me, m=257").expect("write message");
        let sign: Vec<String> = [
            "sign",
            "--key",
            &path(&dir.file("signing.key")),
            "--in",
            &path(&dir.file("msg.bin")),
            "--out",
            &path(&dir.file("msg.sig")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&sign).expect("sign dispatch should succeed on an m=257 key");

        let verify: Vec<String> = [
            "verify",
            "--key",
            &path(&dir.file("verifying.key")),
            "--in",
            &path(&dir.file("msg.bin")),
            "--sig",
            &path(&dir.file("msg.sig")),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run(&verify).expect("verify dispatch should succeed on a real m=257 signature");
    }

    #[test]
    fn run_unknown_sign_family_subcommand_is_rejected() {
        // Unlike `kalyna-gcm`/etc., `sign`/`verify`/`sign-keygen`/`sign-pubkey` are flat top-level
        // commands with no sub-subcommand - an unrecognized flag surfaces as `UnknownFlag`, not
        // `UnknownCommand`, since `dispatch_sign_command` hands `rest` straight to `parse_*_args`.
        assert_eq!(
            run(&["sign".to_string(), "--bogus".to_string()]),
            Err(CliError::UnknownFlag {
                flag: "--bogus".to_string(),
                suggestion: None,
            })
        );
    }

    type KeygenRun = Box<dyn Fn(PathBuf) -> Result<(), CliError>>;

    // T-241: every secret-key command, as (label, run-with-this-out-path).
    fn secret_keygens() -> Vec<(&'static str, KeygenRun)> {
        vec![
            (
                "keygen",
                Box::new(|out_path| run_keygen_command(&KeygenArgs { out_path })),
            ),
            (
                "sign-keygen163",
                Box::new(|out_path| run_sign_keygen163_command(&SignKeygenArgs { out_path })),
            ),
            (
                "sign-keygen257",
                Box::new(|out_path| run_sign_keygen257_command(&SignKeygenArgs { out_path })),
            ),
            (
                "box-keygen",
                Box::new(|out_path| run_box256_keygen_command(&BoxKeygenArgs { out_path })),
            ),
            (
                "sign-keygen431",
                Box::new(|out_path| run_sign_keygen431_command(&SignKeygenArgs { out_path })),
            ),
            (
                "box-keygen384",
                Box::new(|out_path| run_box384_keygen_command(&BoxKeygenArgs { out_path })),
            ),
            (
                "box-keygen512",
                Box::new(|out_path| run_box512_keygen_command(&BoxKeygenArgs { out_path })),
            ),
        ]
    }

    // T-241 (owner decision 2026-09-23): a keygen run must never destroy an existing key file.
    #[test]
    fn every_keygen_refuses_an_existing_out_and_leaves_it_untouched() {
        let dir = TempDir::new("t241_keygen_exists");
        for (label, keygen) in secret_keygens() {
            let out = dir.file(&format!("{label}.key"));
            std::fs::write(&out, b"an existing key").expect("write existing key");
            assert_eq!(
                keygen(out.clone()),
                Err(CliError::KeyFileExists(out.clone())),
                "{label}"
            );
            assert_eq!(
                std::fs::read(&out).expect("read"),
                b"an existing key",
                "{label}"
            );
        }
        let names: Vec<_> = std::fs::read_dir(&dir.0)
            .expect("list dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(
            names.len(),
            secret_keygens().len(),
            "no stray files: {names:?}"
        );
    }

    #[test]
    fn temp_path_beside_is_unpredictable_and_stays_in_the_same_directory() {
        let dir = TempDir::new("t241_temp_name");
        let out = dir.file("out.bin");
        let a = temp_path_beside(&out).expect("temp path");
        let b = temp_path_beside(&out).expect("temp path");
        assert_ne!(a, b);
        assert_eq!(a.parent(), out.parent());
        assert_eq!(b.parent(), out.parent());
    }

    #[test]
    fn create_private_new_refuses_an_existing_path() {
        let dir = TempDir::new("t241_create_new");
        let path = dir.file("taken.bin");
        std::fs::write(&path, b"keep me").expect("write");
        let err = create_private_new(&path).expect_err("must not open an existing path");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).expect("read"), b"keep me");
    }

    #[cfg(unix)]
    #[test]
    fn every_keygen_writes_its_key_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("t241_keygen_mode");
        for (label, keygen) in secret_keygens() {
            let out = dir.file(&format!("{label}.key"));
            keygen(out.clone()).expect("keygen");
            let mode = std::fs::metadata(&out).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{label}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn keygen_refuses_a_symlink_at_out_and_leaves_its_target_untouched() {
        let dir = TempDir::new("t241_keygen_symlink");
        let target = dir.file("victim.txt");
        std::fs::write(&target, b"not a key").expect("write target");
        let link = dir.file("key.bin");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(run_keygen_command(&KeygenArgs {
            out_path: link.clone()
        })
        .is_err());
        assert_eq!(std::fs::read(&target).expect("read"), b"not a key");
    }

    #[cfg(unix)]
    #[test]
    fn decrypt_output_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("t241_decrypt_mode");
        write_typed_key(&dir.file("key.bin"), KeyKind::Symmetric, &[0x42u8; 32]);
        std::fs::write(dir.file("pt.bin"), b"secret plaintext").expect("write input");
        let enc = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("pt.bin")),
            out_path: Sink::File(dir.file("ct.bin")),
            force: false,
        };
        run_secretstream_command(false, &enc).expect("encrypt");
        let dec = SecretstreamArgs {
            credential: Credential::Key(dir.file("key.bin")),
            in_path: Source::File(dir.file("ct.bin")),
            out_path: Sink::File(dir.file("out.bin")),
            force: false,
        };
        run_secretstream_command(true, &dec).expect("decrypt");
        let mode = std::fs::metadata(dir.file("out.bin"))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // T-255: strict parsing, help, exit codes.

    #[test]
    fn wrong_length_exit_class_pins_every_length_kind() {
        let class = |what| {
            CliError::WrongLength {
                what,
                expected: 1,
                actual: 0,
            }
            .exit_code()
        };
        for what in [
            LengthOf::Key,
            LengthOf::Nonce,
            LengthOf::Tweak,
            LengthOf::Iv,
            LengthOf::SigningKey,
            LengthOf::VerifyingKey,
            LengthOf::BoxSecretKey,
            LengthOf::BoxPublicKey,
            LengthOf::Box384SecretKey,
            LengthOf::Box384PublicKey,
            LengthOf::Box512SecretKey,
            LengthOf::Box512PublicKey,
        ] {
            assert_eq!(class(what), 3, "{what}");
        }
        for what in [LengthOf::InputBlock, LengthOf::Signature, LengthOf::Tag] {
            assert_eq!(class(what), 1, "{what}");
        }
    }

    #[test]
    fn edit_distance_counts_a_transposition_as_one_edit() {
        assert_eq!(edit_distance("encrypt", "encrypt"), 0);
        assert_eq!(edit_distance("encrpyt", "encrypt"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", ""), 3);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn suggest_needs_a_plausible_typo() {
        let names = ["encrypt", "decrypt", "hash"];
        assert_eq!(suggest("encrpyt", names), Some("encrypt"));
        assert_eq!(suggest("hsah", names), Some("hash"));
        assert_eq!(suggest("foo", names), None);
        assert_eq!(suggest("--kye", ["--key", "--in"]), Some("--key"));
        assert_eq!(suggest("--zzzzzz", ["--key", "--in", "--help"]), None);
    }

    #[test]
    fn scan_rejects_repeats_missing_values_and_positionals() {
        let args = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        let scan = |v: &[&str]| ArgScanner::scan(&args(v), &["--in", "--out"], &["--raw"]).err();
        assert_eq!(
            scan(&["--in", "a", "--in=b"]),
            Some(CliError::RepeatedFlag("--in"))
        );
        assert_eq!(
            scan(&["--raw", "--raw"]),
            Some(CliError::RepeatedFlag("--raw"))
        );
        assert_eq!(scan(&["--in"]), Some(CliError::MissingValue("--in")));
        assert_eq!(
            scan(&["--in", "--out", "x"]),
            Some(CliError::MissingValue("--in"))
        );
        assert_eq!(scan(&["--in="]), Some(CliError::MissingValue("--in")));
        assert_eq!(
            scan(&["--raw=yes"]),
            Some(CliError::FlagTakesNoValue("--raw"))
        );
        assert_eq!(
            scan(&["file.txt"]),
            Some(CliError::UnexpectedArgument("file.txt".to_string()))
        );
        assert_eq!(
            scan(&["--otu", "x"]),
            Some(CliError::UnknownFlag {
                flag: "--otu".to_string(),
                suggestion: Some("--out"),
            })
        );
        let ok = ArgScanner::scan(
            &args(&["--in=--odd", "--out", "o"]),
            &["--in", "--out"],
            &[],
        )
        .expect("scan");
        assert_eq!(ok.path("--in"), Ok(PathBuf::from("--odd")));
    }

    #[test]
    fn every_command_in_the_table_has_its_own_help_and_dispatches() {
        for Command { name, help, .. } in COMMANDS {
            assert_ne!(*help, TOP_LEVEL_HELP, "{name}");
            assert!(help.starts_with(&format!("uacrypt {name} ")), "{name}");
            assert_eq!(
                run(&[(*name).to_string(), "--help".to_string()]),
                Ok(()),
                "{name}"
            );
        }
    }

    #[test]
    fn every_command_run_dispatches_is_in_the_table() {
        let src = include_str!("lib.rs");
        let start = src.find("pub fn run(args: &[String])").expect("run");
        let body = &src[start
            ..start
                + src[start..]
                    .find(
                        "
}
",
                    )
                    .expect("end of run")];
        // Top-level arms only (8-space indent); deeper `Some("encrypt")` lines are subcommands.
        let mut found = Vec::new();
        for line in body.lines() {
            let Some(arm) = line.strip_prefix("        Some(") else {
                continue;
            };
            let head = arm.split("=>").next().unwrap_or_default();
            found.extend(head.split('"').skip(1).step_by(2).map(str::to_string));
        }
        assert!(found.len() > 15, "{found:?}");
        for name in found.iter().filter(|n| *n != "help") {
            assert!(
                COMMANDS.iter().any(|c| c.name == name),
                "`{name}` is dispatched by run but missing from COMMANDS"
            );
        }
    }

    #[test]
    fn help_texts_carry_no_internal_references_or_benchmark_flags() {
        let has_ref = |text: &str| {
            text.as_bytes()
                .windows(3)
                .any(|w| (w[0] == b'D' || w[0] == b'T') && w[1] == b'-' && w[2].is_ascii_digit())
        };
        assert!(!has_ref(TOP_LEVEL_HELP));
        for help in COMMANDS.iter().map(|c| c.help) {
            assert!(!has_ref(help), "{help}");
            assert!(!help.contains("--iterations"), "{help}");
        }
    }

    /// T-317: the `hazmat` entry's subcommands, the near-miss suggestions and the hazmat table
    /// name the same eight commands, in the same order; none of them is a top-level command.
    #[test]
    fn hazmat_lists_agree_and_stay_off_the_top_level() {
        let names: Vec<&str> = HAZMAT_COMMANDS.iter().map(|c| c.name).collect();
        assert_eq!(names, HAZMAT_NAMES.to_vec());
        let hazmat = COMMANDS
            .iter()
            .find(|c| c.name == "hazmat")
            .expect("hazmat entry");
        assert_eq!(hazmat.subcommands, HAZMAT_NAMES);
        let moved: Vec<String> = names.iter().map(|n| format!("hazmat {n}")).collect();
        assert_eq!(moved, HAZMAT_MOVED.to_vec());
        for name in names {
            assert!(command_help(name).is_none(), "{name}");
            assert_eq!(unknown_command(name), CliError::MovedToHazmat(name));
        }
    }

    #[test]
    fn every_hazmat_command_has_its_own_help_and_dispatches() {
        for c in HAZMAT_COMMANDS {
            assert!(
                c.help.starts_with(&format!("uacrypt hazmat {} ", c.name)),
                "{}",
                c.name
            );
            let args = ["hazmat", c.name, "--help"].map(String::from);
            assert_eq!(run(&args), Ok(()), "{}", c.name);
        }
    }

    #[test]
    fn every_command_run_hazmat_command_dispatches_is_in_the_hazmat_table() {
        let src = include_str!("lib.rs");
        let start = src
            .find("fn run_hazmat_command(args: &[String])")
            .expect("run_hazmat_command");
        let body = &src[start
            ..start
                + src[start..]
                    .find(
                        "
}
",
                    )
                    .expect("end of run_hazmat_command")];
        let mut found = Vec::new();
        for line in body.lines() {
            let Some(arm) = line.strip_prefix("        ") else {
                continue;
            };
            if arm.starts_with(' ') || !arm.contains("=>") {
                continue;
            }
            let head = arm.split("=>").next().unwrap_or_default();
            found.extend(head.split('"').skip(1).step_by(2).map(str::to_string));
        }
        found.retain(|n| n != "kalyna-cmac");
        let mut want: Vec<String> = HAZMAT_NAMES.iter().map(|n| (*n).to_string()).collect();
        found.sort();
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn hazmat_subcommands_are_the_ones_run_dispatches() {
        for c in HAZMAT_COMMANDS.iter().filter(|c| !c.subcommands.is_empty()) {
            for sub in c.subcommands {
                let r = run(&["hazmat", c.name, sub].map(String::from));
                assert!(
                    !matches!(
                        r,
                        Err(CliError::UnknownCommand { .. } | CliError::MissingSubcommand(_))
                    ),
                    "hazmat {} {sub}: {r:?}",
                    c.name
                );
            }
            assert!(matches!(
                run(&["hazmat", c.name, "nope"].map(String::from)),
                Err(CliError::UnknownCommand { .. })
            ));
        }
    }

    #[test]
    fn removed_commands_point_to_real_commands_and_are_not_commands_themselves() {
        for (old, replacement) in REMOVED_COMMANDS {
            assert!(command_help(replacement).is_some(), "{replacement}");
            assert!(command_help(old).is_none(), "{old}");
            assert_eq!(
                unknown_command(old).exit_code(),
                2,
                "{old} must be a usage error"
            );
            assert!(unknown_command(old)
                .to_string()
                .contains(&format!("`uacrypt {replacement}`")));
        }
    }

    #[test]
    fn key_file_exists_message_has_no_run_of_spaces() {
        let msg = CliError::KeyFileExists(PathBuf::from("k.bin")).to_string();
        assert!(!msg.contains("  "), "{msg}");
    }

    type ParseErr = fn(&[String]) -> Option<CliError>;

    /// The parser each table entry describes (T-264). `completions`/`man` take no flags.
    fn parser_for(name: &str) -> Option<ParseErr> {
        Some(match name {
            "keygen" => |a| parse_keygen_args(a).err(),
            "encrypt" => |a| parse_encrypt_args(a).err(),
            "decrypt" => |a| parse_decrypt_args(a).err(),
            "hash" => |a| parse_hash_args(a).err(),
            "sign-keygen" | "sign-keygen163" | "sign-keygen257" | "sign-keygen431" => {
                |a| parse_sign_keygen_args(a).err()
            }
            "sign-pubkey" => |a| parse_sign_pubkey_args(a).err(),
            "sign" => |a| parse_sign_args(a).err(),
            "verify" => |a| parse_verify_args(a).err(),
            "box-keygen" | "box-keygen256" | "box-keygen384" | "box-keygen512" => {
                |a| parse_box_keygen_args(a).err()
            }
            "box-pubkey" => |a| parse_box_pubkey_args(a).err(),
            "box-seal" => |a| parse_box_seal_args(a).err(),
            "box-open" => |a| parse_box_open_args(a).err(),
            "key-import" => |a| parse_key_import_args(a).err(),
            "kalyna-block" => |a| parse_block_args(a).err(),
            "kalyna-ccm" => |a| parse_ccm_args(a).err(),
            "kalyna-gcm" => |a| parse_gcm_args(a).err(),
            "kalyna-gmac" => |a| parse_gmac_args(a).err(),
            "kalyna-kw" => |a| parse_kw_args(a).err(),
            "kalyna-xts" => |a| parse_xts_args(a).err(),
            "kupyna-digest" => |a| parse_digest_args(a).err(),
            "strumok-crypt" => |a| parse_strumok_args(a).err(),
            _ => return None,
        })
    }

    fn rejects_as_unknown(parse: ParseErr, args: &[&str]) -> bool {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        matches!(parse(&args), Some(CliError::UnknownFlag { .. }))
    }

    /// T-264: each table entry is exactly its parser's flag set - every listed flag is accepted,
    /// every flag of any other entry that this one does not list is refused, so completions and the
    /// man page cannot offer a flag the parser rejects or miss one it takes.
    #[test]
    fn every_table_entry_matches_its_parser_both_ways() {
        let all: Vec<&str> = COMMANDS
            .iter()
            .chain(HAZMAT_COMMANDS)
            .flat_map(|c| c.flags.values.iter().chain(c.flags.bools).copied())
            .collect();
        for c in COMMANDS.iter().chain(HAZMAT_COMMANDS) {
            let Some(parse) = parser_for(c.name) else {
                assert!(
                    matches!(c.name, "completions" | "man" | "hazmat"),
                    "{}: no parser",
                    c.name
                );
                continue;
            };
            for flag in c.flags.values {
                assert!(
                    !rejects_as_unknown(parse, &[flag, "x"]),
                    "{} {flag}",
                    c.name
                );
            }
            for flag in c.flags.bools {
                assert!(!rejects_as_unknown(parse, &[flag]), "{} {flag}", c.name);
            }
            for flag in all
                .iter()
                .filter(|f| !c.flags.values.contains(f) && !c.flags.bools.contains(f))
            {
                assert!(
                    rejects_as_unknown(parse, &[flag, "x"]),
                    "{} accepts {flag}",
                    c.name
                );
            }
            assert!(rejects_as_unknown(parse, &["--not-a-flag"]), "{}", c.name);
        }
    }

    #[test]
    fn no_parser_scans_with_an_inline_flag_list() {
        let src = include_str!("lib.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests {").expect("tests module")];
        assert!(!code.contains("ArgScanner::scan(args, &["));
        assert!(!code.contains("ArgScanner::scan(\n"));
    }

    /// The `--flag` tokens of a help text, whole words only (`--passphrase` is not found inside
    /// `--passphrase-file`).
    fn help_flags(help: &str) -> Vec<&str> {
        help.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
            .filter(|w| w.starts_with("--") && w.len() > 2)
            .collect()
    }

    #[test]
    fn visible_flags_are_in_their_help_and_hidden_ones_are_not() {
        for c in COMMANDS.iter().chain(HAZMAT_COMMANDS) {
            let shown = help_flags(c.help);
            for flag in c.flags.visible() {
                assert!(
                    shown.contains(&flag),
                    "{}: {flag} missing from its --help",
                    c.name
                );
            }
            for flag in c.flags.hidden {
                assert!(
                    c.flags.values.contains(flag) || c.flags.bools.contains(flag),
                    "{}: hidden {flag} is not a flag",
                    c.name
                );
                assert!(
                    !shown.contains(flag),
                    "{}: hidden {flag} in its --help",
                    c.name
                );
            }
        }
        assert_eq!(help_flags("--passphrase-file x"), ["--passphrase-file"]);
    }

    #[test]
    fn every_choice_is_a_value_flag_its_parser_accepts() {
        assert!(KALYNA_VARIANTS
            .iter()
            .all(|v| KalynaVariant::parse(v).is_some()));
        assert!(BIT_VARIANTS.iter().all(|v| HashBits::parse(v).is_some()));
        assert_eq!(
            KEY_KINDS.to_vec(),
            KeyKind::ALL
                .into_iter()
                .map(KeyKind::name)
                .filter(|n| KeyKind::from_name(n).and_then(raw_key_layout).is_some())
                .collect::<Vec<_>>()
        );
        for c in COMMANDS.iter().chain(HAZMAT_COMMANDS) {
            for (flag, values) in c.flags.choices {
                assert!(c.flags.values.contains(flag), "{} {flag}", c.name);
                assert!(!values.is_empty(), "{} {flag}", c.name);
            }
        }
    }

    #[test]
    fn subcommands_are_the_ones_run_dispatches() {
        for c in COMMANDS
            .iter()
            .filter(|c| !c.subcommands.is_empty() && !matches!(c.name, "completions" | "hazmat"))
        {
            for sub in c.subcommands {
                let r = run(&[c.name.to_string(), (*sub).to_string()]);
                assert!(
                    !matches!(
                        r,
                        Err(CliError::UnknownCommand { .. } | CliError::MissingSubcommand(_))
                    ),
                    "{} {sub}: {r:?}",
                    c.name
                );
            }
            assert!(matches!(
                run(&[c.name.to_string(), "nope".to_string()]),
                Err(CliError::UnknownCommand { .. })
            ));
        }
    }

    struct FailingWriter;

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failing_stdout_is_an_io_error_not_a_panic() {
        match write_text(&mut FailingWriter, "#!") {
            Err(CliError::Io { path, message }) => {
                assert_eq!(path, PathBuf::from("<stdout>"));
                assert!(message.contains("disk full"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        let mut sink = Vec::new();
        assert_eq!(write_text(&mut sink, "ok\n"), Ok(()));
        assert_eq!(sink, b"ok\n");
    }

    #[test]
    fn completions_and_man_refuse_bad_arguments() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(matches!(
            run(&v(&["completions"])),
            Err(CliError::MissingSubcommand(_))
        ));
        match run(&v(&["completions", "bsh"])) {
            Err(CliError::UnknownCommand {
                command,
                suggestion,
            }) => {
                assert_eq!(command, "completions bsh");
                assert_eq!(suggestion, Some("bash"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            run(&v(&["completions", "bash", "zsh"])),
            Err(CliError::UnexpectedArgument("zsh".to_string()))
        );
        assert_eq!(
            run(&v(&["man", "1"])),
            Err(CliError::UnexpectedArgument("1".to_string()))
        );
        assert_eq!(run(&v(&["completions", "--help"])), Ok(()));
        assert_eq!(run(&v(&["man", "-h"])), Ok(()));
    }
}
