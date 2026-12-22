//! T-346: a file from another tool (an `.asice` container, a `.p7s` signature, a KEP key) is
//! refused by name, not with advice that cannot help its owner (T-343's non-programmer persona).

mod support;
use support::{uacrypt, write_bytes, TempDir};

/// A ZIP local file header: `.asice`, `.zip`, `.docx`, `.xlsx`.
const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x00\x00mimetypeapplication/vnd.etsi.asic-e+zip";

/// A DER `SEQUENCE` header: `.p7s`, `Key-6.dat`, `.pfx`.
fn der() -> Vec<u8> {
    let mut v = vec![0x30, 0x82, 0x01, 0x00];
    v.resize(260, 0x5a);
    v
}

fn refused(args: &[&str], needle: &str) {
    let r = uacrypt(args);
    assert!(r.failure(), "{args:?} must be refused");
    assert!(
        r.stderr.contains(needle),
        "{args:?}: want {needle:?} in: {}",
        r.stderr
    );
}

fn key(dir: &TempDir, command: &str, name: &str) -> String {
    let path = dir.file(name).display().to_string();
    assert!(uacrypt([command, "--out", &path]).success());
    path
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn decrypt_names_a_zip_and_a_der_file() {
    let dir = TempDir::new("foreign_decrypt");
    let key = key(&dir, "keygen", "k.key");
    let phrase = dir.file("phrase.txt");
    write_bytes(&phrase, b"correct horse battery staple");
    let phrase = phrase.display().to_string();
    let out = dir.file("out");
    let out_s = out.display().to_string();
    for (name, bytes, needle) in [
        ("doc.asice", ZIP.to_vec(), "ZIP"),
        ("doc.p7s", der(), ".p7s"),
    ] {
        let path = dir.file(name);
        write_bytes(&path, &bytes);
        let path = path.display().to_string();
        refused(
            &["decrypt", "--key", &key, "--in", &path, "--out", &out_s],
            needle,
        );
        refused(
            &[
                "decrypt",
                "--passphrase-file",
                &phrase,
                "--in",
                &path,
                "--out",
                &out_s,
            ],
            needle,
        );
    }
    assert!(!out.exists(), "no output from a refused file");
}

/// The ZIP check must not take over a real passphrase file, whose first byte is also `P`.
#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn a_real_or_cut_passphrase_file_is_not_called_a_zip() {
    let dir = TempDir::new("foreign_passphrase");
    let key = key(&dir, "keygen", "k.key");
    let path = dir.file("file.enc");
    let (path_s, out) = (
        path.display().to_string(),
        dir.file("out").display().to_string(),
    );
    for bytes in [&b"P\x01\x01rest"[..], b"P", b"PK"] {
        write_bytes(&path, bytes);
        refused(
            &["decrypt", "--key", &key, "--in", &path_s, "--out", &out],
            "was encrypted with a passphrase, not a key file",
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn verify_and_sign_say_kep_files_are_not_supported() {
    let dir = TempDir::new("foreign_sign");
    let signing = key(&dir, "sign-keygen", "s.key");
    let public = dir.file("s.pub").display().to_string();
    assert!(uacrypt(["sign-pubkey", "--key", &signing, "--out", &public]).success());
    let (doc, p7s, kep) = (
        dir.file("doc.pdf"),
        dir.file("doc.p7s"),
        dir.file("Key-6.dat"),
    );
    write_bytes(&doc, b"%PDF-1.4");
    write_bytes(&p7s, &der());
    write_bytes(&kep, &der());
    let s = |p: &std::path::Path| p.display().to_string();
    refused(
        &[
            "verify",
            "--key",
            &public,
            "--in",
            &s(&doc),
            "--sig",
            &s(&p7s),
        ],
        ".p7s",
    );
    refused(
        &[
            "sign",
            "--key",
            &s(&kep),
            "--in",
            &s(&doc),
            "--out",
            &s(&dir.file("x.sig")),
        ],
        "Key-6.dat, .jks, .pfx",
    );
}

/// `--in Report - 2026.pdf` without quotes reaches the program as three tokens; the lone `-` is a
/// piece of the name, not a flag.
#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn an_unquoted_file_name_gets_the_quotes_hint() {
    for tail in [&["-", "2026.pdf"][..], &["2026.pdf"]] {
        let mut args = vec!["hash", "--in", "Report"];
        args.extend(tail);
        refused(&args, "unexpected argument: ");
        refused(&args, "in quotes");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn signing_help_says_it_is_not_a_kep() {
    for command in ["sign-keygen", "sign", "verify"] {
        let r = uacrypt([command, "--help"]);
        assert!(r.stdout.contains("KEP"), "{command} --help: {}", r.stdout);
    }
}
