//! T-332 / D-274: `sign-keygen` makes an m=257 key, m=163 needs `sign-keygen163`, and every command
//! that uses an m=163 key says once on stderr that the curve is weak. m=257 commands print no such
//! line, and the warning never reaches stdout.

mod support;
use support::{assert_key_line, uacrypt, write_bytes, write_key, TempDir};

const WARNING: &str = "uacrypt: warning: DSTU 4145 m=163";

fn p(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

fn ok(r: &support::Run) {
    assert!(r.success(), "code {:?}, stderr: {}", r.code, r.stderr);
}

fn warnings(r: &support::Run) -> usize {
    r.stderr.matches(WARNING).count()
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn sign_keygen_writes_an_m257_key_without_a_warning() {
    let dir = TempDir::new("weak_keygen257");
    let sk = dir.file("s.key");
    let r = uacrypt(["sign-keygen", "--out", p(&sk)]);
    ok(&r);
    assert_key_line(&sk, "UACRYPT-SECRET-SIGN257", 33);
    assert_eq!(warnings(&r), 0, "{}", r.stderr);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn sign_keygen257_still_writes_an_m257_key() {
    let dir = TempDir::new("weak_keygen257_alias");
    let sk = dir.file("s.key");
    let r = uacrypt(["sign-keygen257", "--out", p(&sk)]);
    ok(&r);
    assert_key_line(&sk, "UACRYPT-SECRET-SIGN257", 33);
    assert_eq!(warnings(&r), 0, "{}", r.stderr);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn every_m163_command_warns_once_and_m257_never_does() {
    let dir = TempDir::new("weak_m163_warns");
    let msg = dir.file("msg");
    write_bytes(&msg, b"T-332");
    for (keygen, warned) in [("sign-keygen163", 1), ("sign-keygen", 0)] {
        let sk = dir.file(&format!("{keygen}.key"));
        let vk = dir.file(&format!("{keygen}.pub"));
        let sig = dir.file(&format!("{keygen}.sig"));
        let runs = [
            uacrypt([keygen, "--out", p(&sk)]),
            uacrypt(["sign-pubkey", "--key", p(&sk), "--out", p(&vk)]),
            uacrypt(["sign", "--key", p(&sk), "--in", p(&msg), "--out", p(&sig)]),
            uacrypt(["verify", "--key", p(&vk), "--in", p(&msg), "--sig", p(&sig)]),
        ];
        for r in &runs {
            ok(r);
            assert_eq!(warnings(r), warned, "{keygen}: {}", r.stderr);
            assert!(!r.stdout.contains(WARNING), "{keygen}: {}", r.stdout);
        }
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn the_warning_stays_off_stdout_and_prints_once_per_run() {
    let dir = TempDir::new("weak_stdout");
    let sk = dir.file("s.key");
    let msg = dir.file("msg");
    let sig = dir.file("sig");
    write_bytes(&msg, b"T-332");
    ok(&uacrypt(["sign-keygen163", "--out", p(&sk)]));

    let r = uacrypt(["sign-pubkey", "--key", p(&sk), "--out", "-"]);
    ok(&r);
    assert_eq!(warnings(&r), 1, "{}", r.stderr);
    assert!(
        r.stdout.starts_with("uacrypt-sign163-public"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("warning"), "{}", r.stdout);
    let r = uacrypt([
        "sign",
        "--key",
        p(&sk),
        "--in",
        p(&msg),
        "--out",
        p(&sig),
        "--iterations",
        "3",
    ]);
    ok(&r);
    assert_eq!(warnings(&r), 1, "{}", r.stderr);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn a_rejected_m163_key_fails_with_its_own_error_and_no_warning() {
    let dir = TempDir::new("weak_bad_key");
    let msg = dir.file("msg");
    let sk = dir.file("zero.key");
    write_bytes(&msg, b"T-332");
    write_key(&sk, "UACRYPT-SECRET-SIGN163", &[0u8; 21]);
    for argv in [
        vec!["sign-pubkey", "--key", p(&sk), "--out", "-"],
        vec!["sign", "--key", p(&sk), "--in", p(&msg), "--out", "-"],
    ] {
        let r = uacrypt(&argv);
        assert!(r.failure(), "{argv:?}: {}", r.stderr);
        assert!(
            r.stderr.contains("--key is not a valid signing key"),
            "{argv:?}: {}",
            r.stderr
        );
        assert_eq!(warnings(&r), 0, "{argv:?}: {}", r.stderr);
    }
}

/// Makes an m=163 key pair, a message and a valid signature in `dir`.
fn m163_fixture(dir: &TempDir) -> [std::path::PathBuf; 4] {
    let [sk, vk, msg, sig] = ["s.key", "v.pub", "msg", "sig"].map(|n| dir.file(n));
    write_bytes(&msg, b"T-332");
    ok(&uacrypt(["sign-keygen163", "--out", p(&sk)]));
    ok(&uacrypt(["sign-pubkey", "--key", p(&sk), "--out", p(&vk)]));
    ok(&uacrypt([
        "sign",
        "--key",
        p(&sk),
        "--in",
        p(&msg),
        "--out",
        p(&sig),
    ]));
    [sk, vk, msg, sig]
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn a_command_refused_before_its_work_prints_no_warning() {
    let dir = TempDir::new("weak_refused");
    let [sk, vk, msg, sig] = m163_fixture(&dir);
    let short_sig = dir.file("short.sig");
    write_bytes(&short_sig, &[0u8; 5]);
    let missing = dir.file("missing.bin");
    let fresh_sig = dir.file("fresh.sig");
    for argv in [
        vec![
            "sign",
            "--key",
            p(&sk),
            "--in",
            p(&missing),
            "--out",
            p(&fresh_sig),
        ],
        vec![
            "verify",
            "--key",
            p(&vk),
            "--in",
            p(&missing),
            "--sig",
            p(&sig),
        ],
        vec!["sign", "--key", p(&sk), "--in", p(&msg), "--out", p(&sig)],
        vec!["sign-pubkey", "--key", p(&sk), "--out", p(&vk)],
        vec![
            "verify",
            "--key",
            p(&vk),
            "--in",
            p(&msg),
            "--sig",
            p(&short_sig),
        ],
    ] {
        let r = uacrypt(&argv);
        assert!(r.failure(), "{argv:?}: {}", r.stderr);
        assert_eq!(warnings(&r), 0, "{argv:?}: {}", r.stderr);
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn verify_with_iterations_warns_once() {
    let dir = TempDir::new("weak_verify_iter");
    let [_, vk, msg, sig] = m163_fixture(&dir);
    let r = uacrypt([
        "verify",
        "--key",
        p(&vk),
        "--in",
        p(&msg),
        "--sig",
        p(&sig),
        "--iterations",
        "3",
    ]);
    ok(&r);
    assert_eq!(warnings(&r), 1, "{}", r.stderr);
}
