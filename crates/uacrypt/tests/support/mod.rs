//! Shared harness for `uacrypt`'s binary-level (subprocess) smoke tests - `docs/TASKS.md` T-200.
//!
//! Deliberately hand-rolled `std::process::Command`, not `assert_cmd`: `crates/uacrypt/Cargo.toml`
//! has no `[dev-dependencies]` that add a crate, and this project's own `xtask` is documented as
//! "deliberately zero dependencies" for exactly this kind of harness code (T-200's own harness
//! decision). `env!("CARGO_BIN_EXE_uacrypt")` gives the exact built-binary path with no
//! `target/debug`-vs-`release`/`.exe`-suffix guessing - confirmed populated for this crate's own
//! integration tests before this module was written, not assumed.
//!
//! Every test that uses [`uacrypt`] spawns a real OS process - Miri cannot do that at all
//! (confirmed empirically: even a plain `Path::exists()` call in a throwaway probe test aborted
//! under Miri's isolation). Every `#[test]` in every file that calls [`uacrypt`] must carry
//! `#[cfg_attr(miri, ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess")]`.

#![allow(dead_code)] // shared across many test binaries; not every file uses every helper.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

/// A per-test scratch directory under the OS temp dir, cleaned up on drop. Mirrors
/// `crates/uacrypt/src/lib.rs`'s own `#[cfg(test)] mod tests::TempDir` exactly (same naming
/// scheme, same "unique label per test, not a real uniqueness guarantee" discipline) - avoids
/// collisions between tests running in parallel within one test-binary process without pulling in
/// a `tempfile`-style dependency.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("uacrypt_smoke_{label}_{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir for smoke test");
        Self(path)
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The result of one real `uacrypt` subprocess invocation - exit code plus captured
/// stdout/stderr, exactly what a shell/CI consumer actually sees (never covered by the existing
/// 140 in-process `#[test]` fns in `crates/uacrypt/src/lib.rs`, which only ever assert on the
/// library's own `Result`).
pub struct Run {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub fn failure(&self) -> bool {
        self.code.is_some_and(|c| c != 0)
    }
}

/// Spawns the real, compiled `uacrypt` binary with `args`, waits for it to exit, and captures its
/// exit code plus stdout/stderr as UTF-8 (lossy - this project's own file paths/messages are
/// always valid UTF-8 per `CLAUDE.md`'s "UTF-8 everywhere" rule, so lossy conversion never hides a
/// real mismatch in practice).
pub fn uacrypt<I, S>(args: I) -> Run
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let exe = env!("CARGO_BIN_EXE_uacrypt");
    let output = Command::new(exe)
        .args(args)
        .output()
        .expect("spawn the real uacrypt binary");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

pub fn write_bytes(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write test fixture");
}

pub fn read_bytes(path: &std::path::Path) -> Vec<u8> {
    std::fs::read(path).expect("read test output")
}

/// Writes `len` bytes to `path` via a small repeated chunk, streamed through a normal `File`
/// rather than materializing the whole fixture as one `Vec<u8>` in the *test* process (T-200's
/// streaming-boundedness proof needs a genuinely large file, and there is no reason the test
/// harness itself should buffer it all just to create it).
pub fn write_large_file(path: &std::path::Path, len: usize) {
    use std::io::Write;
    let mut file = std::fs::File::create(path).expect("create large fixture file");
    let chunk = vec![0xABu8; 1024 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        file.write_all(&chunk[..n])
            .expect("write large fixture chunk");
        remaining -= n;
    }
}

/// Spawns the real `uacrypt` binary the same way [`uacrypt`] does, and returns its peak resident
/// memory in bytes, as the OS reports it, alongside the normal [`Run`] result.
///
/// The number is the kernel's own peak for the whole life of the process, read once after it has
/// ended, so a fast command cannot end before a first sample (T-355).
pub fn uacrypt_with_peak_rss<I, S>(args: I) -> (Run, u64)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    use std::process::Stdio;

    let mut command = Command::new(env!("CARGO_BIN_EXE_uacrypt"));
    command.args(args).stdout(Stdio::piped());
    peak_rss_of(command)
}

/// [`uacrypt_with_peak_rss`] with stdin read from `stdin_path` and stdout written to
/// `stdout_path` - the process reads fd 0 and writes fd 1 (`--in -`/`--out -`, T-260) without the
/// test holding either stream in memory or risking a pipe deadlock.
pub fn uacrypt_with_peak_rss_stdio<I, S>(
    args: I,
    stdin_path: &std::path::Path,
    stdout_path: &std::path::Path,
) -> (Run, u64)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(env!("CARGO_BIN_EXE_uacrypt"));
    command
        .args(args)
        .stdin(std::fs::File::open(stdin_path).expect("open stdin fixture"))
        .stdout(std::fs::File::create(stdout_path).expect("create stdout file"));
    peak_rss_of(command)
}

#[cfg(windows)]
fn peak_rss_of(mut command: Command) -> (Run, u64) {
    use std::os::windows::io::AsHandle;

    let child = command
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the real uacrypt binary");
    let process = child
        .as_handle()
        .try_clone_to_owned()
        .expect("duplicate the process handle");
    let output = child
        .wait_with_output()
        .expect("wait for uacrypt subprocess");
    let peak = peak_working_set(&process);
    assert_ne!(peak, 0, "the kernel reported no memory for the process");
    let run = Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    (run, peak)
}

/// `wait4` is the wait that also returns the peak, so the pipes are read here and not by
/// `wait_with_output`, which would reap the process first.
#[cfg(unix)]
#[allow(clippy::zombie_processes)] // reaped by `wait4`, which the lint does not know
fn peak_rss_of(mut command: Command) -> (Run, u64) {
    use std::io::Read;

    let mut child = command
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the real uacrypt binary");
    let mut stderr_pipe = child.stderr.take().expect("stderr is piped");
    let stderr = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr_pipe.read_to_end(&mut bytes).expect("read stderr");
        bytes
    });
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout).expect("read stdout");
    }
    let stderr = stderr.join().expect("stderr reader");
    let (status, peak) = wait_with_peak(&child);
    assert_ne!(peak, 0, "the kernel reported no memory for the process");
    let run = Run {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    };
    (run, peak)
}

/// Reaps `child` and returns its exit status and peak resident memory in bytes. On Linux the peak
/// also covers the moment before `exec`, when the child still shares this test process's memory:
/// it can read a few MiB high, never low.
#[cfg(unix)]
fn wait_with_peak(child: &std::process::Child) -> (std::process::ExitStatus, u64) {
    use std::os::unix::process::ExitStatusExt;

    let pid = libc::pid_t::try_from(child.id()).expect("a pid fits pid_t");
    let mut status = 0;
    // SAFETY: all-zero is a valid value of this plain C struct of integers.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: both pointers are to live, writable values of the types `wait4` expects.
        let reaped = unsafe { libc::wait4(pid, &raw mut status, 0, &raw mut usage) };
        if reaped == pid {
            break;
        }
        let error = std::io::Error::last_os_error();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted, "{error}");
    }
    let max_rss = u64::try_from(usage.ru_maxrss).expect("a size is not negative");
    // macOS counts bytes, the other systems KiB.
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    (std::process::ExitStatus::from_raw(status), max_rss * unit)
}

/// An open handle keeps the counter readable after the exit.
#[cfg(windows)]
fn peak_working_set(process: &std::os::windows::io::OwnedHandle) -> u64 {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };

    let size = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS>()).expect("small");
    // SAFETY: all-zero is a valid value of this plain C struct of integers.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the whole call and `counters` is `size` writable bytes.
    let ok = unsafe { K32GetProcessMemoryInfo(process.as_raw_handle(), &mut counters, size) };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    counters.PeakWorkingSetSize as u64
}

/// A typed key line (`docs/CLI.md` "Key files", D-212) built independently of `uacrypt`'s own
/// private encoder: plain `format!` hex and `dstu_core`'s Kupyna-256 for the check value.
/// `smoke_typed_keys.rs` cross-checks it against the same golden lines `keyfile`'s unit tests pin.
/// It can wrap any bytes, including invalid key material with a correct check value, so a test
/// can reach a command's own key validation behind the key-file layer.
pub fn typed_key_line(prefix: &str, raw: &[u8]) -> String {
    let mut hasher = dstu_core::hazmat::kupyna::Kupyna256Hasher::new();
    hasher.update(b"uacrypt-key-v1\0");
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw);
    let digest = hasher.finalize();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("{prefix}:{}:{}\n", hex(raw), hex(&digest[..4]))
}

/// Writes [`typed_key_line`] to `path`.
pub fn write_key(path: &std::path::Path, prefix: &str, raw: &[u8]) {
    write_bytes(path, typed_key_line(prefix, raw).as_bytes());
}

/// Asserts `path` holds exactly one typed key line of `prefix` with a `key_len`-byte key, and that
/// its check value is the one [`typed_key_line`] computes independently. Returns the key bytes.
pub fn assert_key_line(path: &std::path::Path, prefix: &str, key_len: usize) -> Vec<u8> {
    let text = String::from_utf8(read_bytes(path)).expect("a key file is UTF-8 text");
    let fields: Vec<&str> = text.trim_end_matches('\n').split(':').collect();
    assert_eq!(fields.len(), 3, "{text:?}");
    assert_eq!(fields[0], prefix);
    assert_eq!(fields[1].len(), 2 * key_len, "{text:?}");
    let key: Vec<u8> = (0..key_len)
        .map(|i| u8::from_str_radix(&fields[1][2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    assert_eq!(text, typed_key_line(prefix, &key));
    key
}
