//! T-215: confirm a freed key handle's own backing memory is actually zeroed, not just that the
//! standalone `dstu_memzero` helper (already covered by `ffi_tests.rs`'s `memzero_wipes_buffer`)
//! works on a buffer nobody claims is linked to key lifecycle at all.
//!
//! Reading memory *after* `dstu_*_key_free` returns is undefined behavior - the allocator is free
//! to reuse, unmap, or poison the page, and this would not survive Miri. The well-defined
//! alternative used here: a `#[global_allocator]` installed only in this test binary that captures
//! the bytes at a *matching* pointer inside its own `dealloc` call, i.e. after the wrapped key
//! type's `Drop`/zeroize has already run (Rust drops the pointee in place before the `Box`
//! deallocates its backing memory) but *before* the real allocator reclaims the page - the memory
//! is still logically the allocator's own view at that point, so this is legal, not UB. Capture is
//! filtered by exact pointer address (set immediately before the one `free` call under test, cleared
//! immediately after) rather than by allocation size alone, so an unrelated same-sized allocation
//! freed concurrently by another test in this binary cannot produce a false positive.
//!
//! This crate's key types don't implement the `zeroize` crate's `ZeroizeOnDrop` marker trait
//! specifically - they hand-roll `impl Drop { fn drop(&mut self) { self.0.zeroize() } }` instead
//! (e.g. `dstu_core::crypto_auth::Key`), so a compile-time `T: ZeroizeOnDrop` trait-bound assertion
//! (the advisor-suggested second signal) doesn't type-check against this codebase's actual pattern
//! - this runtime capture is the one instrument used here, not paired with a trait assertion.
//!
//! **Excluded under Miri on Windows only** (`#![cfg(not(all(miri, windows)))]` below). First
//! discovered on this project's own Windows dev machine: registering ANY custom
//! `#[global_allocator]` (confirmed with a minimal 15-line repro containing none of this crate's
//! own logic - a bare passthrough to `System`) makes libtest's own internal teardown
//! (`Box<Counter<Channel<CompletedTest>>>`'s drop, deallocating the harness's own result-reporting
//! channel) fail a Stacked Borrows check inside `std::sys::alloc::windows::dealloc`'s hidden
//! size-header lookup (`(ptr as *mut Header).sub(1)`) there. That's a Windows-target-specific code
//! path with no Linux equivalent - confirmed by actually running this file's real, un-excluded
//! form under `cargo +nightly miri test` on the project's Raspberry Pi (real `aarch64-unknown-
//! linux-gnu`): all 6 tests pass clean, including the negative control. CI's own Miri job
//! (`.github/workflows/rust.yml`, `ubuntu-latest`, `dstu-core-capi` in its matrix) is the same OS
//! family as that confirmation, so this file runs there for real - the Windows-only exclusion below
//! is scoped as narrowly as the actual finding, not a blanket Miri skip. The crash happens in the
//! test *harness's own* teardown regardless of which individual tests run, so on Windows a per-test
//! `#[cfg_attr(miri, ignore = "...")]` (this project's usual pattern, e.g. `crates/uacrypt/tests/
//! support/mod.rs`'s subprocess-spawning tests) can't avoid it - only excluding the whole file (and
//! therefore the `#[global_allocator]` registration itself) can, hence the file-level cfg rather
//! than a per-test one.
#![cfg(not(all(miri, windows)))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;

use dstu_core::hazmat::kupyna_kmac::Kupyna256Kmac;
use dstu_core_capi::auth::{dstu_auth_key_free, dstu_auth_key_generate, DstuAuthKey};
use dstu_core_capi::error::DstuStatus;
use dstu_core_capi::secretbox::{
    dstu_secretbox_key_free, dstu_secretbox_key_generate, DstuSecretboxKey,
};
use dstu_core_capi::secretstream::{
    dstu_secretstream_file_decryptor_free, dstu_secretstream_file_decryptor_new,
    dstu_secretstream_file_encryptor_free, dstu_secretstream_file_encryptor_new,
    dstu_secretstream_key_free, dstu_secretstream_key_from_bytes, dstu_secretstream_key_generate,
    dstu_secretstream_pull_free, dstu_secretstream_pull_init, dstu_secretstream_push_free,
    dstu_secretstream_push_init, DstuFileEncryptor, DstuPushState, DstuSecretstreamKey,
};
use dstu_core_capi::sign::{dstu_sign_key_free, dstu_sign_key_generate, DstuSigningKey};
use dstu_core_capi::stream::{dstu_stream_key_free, dstu_stream_key_generate, DstuStreamKey};

use dstu_core_capi::box384::{
    dstu_box384_secretkey_bytes, dstu_box384_secretkey_free, dstu_box384_secretkey_generate,
    DstuBox384SecretKey,
};
use dstu_core_capi::box512::{
    dstu_box512_secretkey_bytes, dstu_box512_secretkey_free, dstu_box512_secretkey_generate,
    DstuBox512SecretKey,
};
use dstu_core_capi::crypto_box::{
    dstu_box_secretkey_bytes, dstu_box_secretkey_free, dstu_box_secretkey_generate,
    DstuBoxSecretKey,
};
use dstu_core_capi::kdf::{
    dstu_kdf_master_key_free, dstu_kdf_master_key_generate, DstuKdfMasterKey,
};
use dstu_core_capi::sign257::{
    dstu_sign257_key_free, dstu_sign257_key_generate, DstuSigningKey257,
};
use dstu_core_capi::sign431::{
    dstu_sign431_key_free, dstu_sign431_key_generate, DstuSigningKey431,
};

/// The secret a freed handle must not hold any more, for handles that also hold public data and so
/// are never all-zero. A window of `WINDOW` bytes is enough to call it a leftover.
static SECRET: [AtomicU8; 64] = [const { AtomicU8::new(0) }; 64];
static SECRET_LEN: AtomicUsize = AtomicUsize::new(0);
static CAPTURED_SECRET: AtomicBool = AtomicBool::new(false);
const WINDOW: usize = 8;

/// Whether `size` bytes at `ptr` contain any `WINDOW` consecutive bytes of `SECRET`.
///
/// # Safety
/// `ptr` must be valid for reading `size` bytes.
unsafe fn holds_secret(ptr: *const u8, size: usize) -> bool {
    let len = SECRET_LEN.load(Ordering::SeqCst);
    (0..(len + 1).saturating_sub(WINDOW)).any(|from| {
        (0..(size + 1).saturating_sub(WINDOW)).any(|at| {
            (0..WINDOW).all(|i| {
                let byte = unsafe { ptr.add(at + i).read() };
                byte == SECRET[from + i].load(Ordering::Relaxed)
            })
        })
    })
}

struct CapturingAllocator;

/// 0 means "not currently watching any pointer" - never a valid allocation address.
static TARGET_PTR: AtomicUsize = AtomicUsize::new(0);
static CAPTURE_FIRED: AtomicBool = AtomicBool::new(false);
static CAPTURED_ALL_ZERO: AtomicBool = AtomicBool::new(false);
static CAPTURED_LEN: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CapturingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TARGET_PTR.load(Ordering::SeqCst) == ptr as usize {
            // Raw-pointer byte reads, deliberately not `slice::from_raw_parts` - constructing a
            // `&[u8]` here and iterating it performs an implicit reborrow/retag under Stacked
            // Borrows that Miri treats as invalidating the allocation-wide provenance the
            // Windows target's own `System::deallocate` needs afterward for its hidden
            // size-header lookup (`(ptr as *mut Header).sub(1)`) - confirmed the hard way, this
            // exact function failed under `cargo +nightly miri test` with a
            // "tag does not exist in the borrow stack" error until switched to this form. A raw
            // `.read()` through the original pointer's own provenance, with no new reference
            // created, doesn't have that effect.
            let all_zero = (0..layout.size()).all(|i| unsafe { ptr.add(i).read() } == 0);
            CAPTURED_ALL_ZERO.store(all_zero, Ordering::SeqCst);
            CAPTURED_LEN.store(layout.size(), Ordering::SeqCst);
            CAPTURED_SECRET.store(holds_secret(ptr, layout.size()), Ordering::SeqCst);
            CAPTURE_FIRED.store(true, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
}

#[global_allocator]
static ALLOC: CapturingAllocator = CapturingAllocator;

/// Serializes the whole "arm capture -> free -> read capture" window across tests in this binary -
/// cargo runs `#[test]` fns in parallel threads by default, and two tests both watching a pointer
/// at once would race on the shared statics above.
static CAPTURE_WINDOW: Mutex<()> = Mutex::new(());

/// Arms capture for `ptr`, calls `free_fn(ptr)`, disarms, and asserts the freed handle's backing
/// memory was observed and was all-zero.
fn assert_free_zeroizes<T>(label: &str, ptr: *mut T, free_fn: unsafe extern "C" fn(*mut T)) {
    let _guard = CAPTURE_WINDOW.lock().unwrap_or_else(|e| e.into_inner());
    CAPTURE_FIRED.store(false, Ordering::SeqCst);
    CAPTURED_ALL_ZERO.store(false, Ordering::SeqCst);
    TARGET_PTR.store(ptr as usize, Ordering::SeqCst);

    unsafe { free_fn(ptr) };

    TARGET_PTR.store(0, Ordering::SeqCst);
    assert!(
        CAPTURE_FIRED.load(Ordering::SeqCst),
        "{label}: never observed a dealloc of the freed handle's own pointer - the allocator hook \
         didn't fire, this test proves nothing"
    );
    assert!(
        CAPTURED_LEN.load(Ordering::SeqCst) > 0,
        "{label}: captured a zero-length allocation, suspicious"
    );
    assert!(
        CAPTURED_ALL_ZERO.load(Ordering::SeqCst),
        "{label}: freed key handle's backing memory was NOT all-zero"
    );
}

/// Frees `ptr` with the capture armed and returns whether its memory still held part of `secret`.
/// Asserts first that the live handle does hold it, so a wrong `secret` cannot pass.
fn secret_survives_free<T>(
    label: &str,
    ptr: *mut T,
    secret: &[u8],
    free_fn: unsafe extern "C" fn(*mut T),
) -> bool {
    let _guard = CAPTURE_WINDOW.lock().unwrap_or_else(|e| e.into_inner());
    for (slot, &byte) in SECRET.iter().zip(secret) {
        slot.store(byte, Ordering::Relaxed);
    }
    SECRET_LEN.store(secret.len(), Ordering::SeqCst);
    assert!(
        unsafe { holds_secret(ptr.cast::<u8>(), std::mem::size_of::<T>()) },
        "{label}: the live handle does not hold the secret, this test proves nothing"
    );
    CAPTURE_FIRED.store(false, Ordering::SeqCst);
    CAPTURED_SECRET.store(true, Ordering::SeqCst);
    TARGET_PTR.store(ptr as usize, Ordering::SeqCst);

    unsafe { free_fn(ptr) };

    TARGET_PTR.store(0, Ordering::SeqCst);
    SECRET_LEN.store(0, Ordering::SeqCst);
    assert!(
        CAPTURE_FIRED.load(Ordering::SeqCst),
        "{label}: never observed the dealloc"
    );
    CAPTURED_SECRET.load(Ordering::SeqCst)
}

macro_rules! box_key_is_wiped {
    ($($name:ident, $handle:ty, $len:expr, $generate:ident, $bytes:ident, $free:ident;)*) => {$(
        #[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
        #[test]
        fn $name() {
            let mut ptr: *mut $handle = std::ptr::null_mut();
            assert_eq!(unsafe { $generate(&mut ptr) }, DstuStatus::DSTU_OK);
            let mut secret = [0u8; $len];
            assert_eq!(unsafe { $bytes(ptr, secret.as_mut_ptr()) }, DstuStatus::DSTU_OK);
            assert!(!secret_survives_free(stringify!($name), ptr, &secret, $free));
        }
    )*};
}

box_key_is_wiped! {
    box_secret_key_is_wiped, DstuBoxSecretKey, 32,
        dstu_box_secretkey_generate, dstu_box_secretkey_bytes, dstu_box_secretkey_free;
    box384_secret_key_is_wiped, DstuBox384SecretKey, 48,
        dstu_box384_secretkey_generate, dstu_box384_secretkey_bytes, dstu_box384_secretkey_free;
    box512_secret_key_is_wiped, DstuBox512SecretKey, 64,
        dstu_box512_secretkey_generate, dstu_box512_secretkey_bytes, dstu_box512_secretkey_free;
}

/// `Kupyna256Kmac(key, "DSTU-secretstream-v2" || header)`, as `crypto_secretstream` derives it.
fn initial_subkey(key: &[u8; 32], header: &[u8; 32]) -> [u8; 32] {
    let message = [&b"DSTU-secretstream-v2"[..], header].concat();
    Kupyna256Kmac::mac(key, &message).expect("a 32-byte key")
}

/// The stream states hold the subkey derived from the key and the header, not the key itself.
#[cfg_attr(
    miri,
    ignore = "reads the struct's padding, which Miri calls uninitialized"
)]
#[test]
fn stream_states_are_wiped() {
    let key_bytes = [7u8; 32];
    let key = unsafe { dstu_secretstream_key_from_bytes(key_bytes.as_ptr()) };
    let mut header = [0u8; 32];
    let mut push: *mut DstuPushState = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_secretstream_push_init(key, &mut push, header.as_mut_ptr()) },
        DstuStatus::DSTU_OK
    );
    let pull = unsafe { dstu_secretstream_pull_init(key, header.as_ptr()) };
    let subkey = initial_subkey(&key_bytes, &header);
    assert!(!secret_survives_free(
        "push state",
        push,
        &subkey,
        dstu_secretstream_push_free
    ));
    assert!(!secret_survives_free(
        "pull state",
        pull,
        &subkey,
        dstu_secretstream_pull_free
    ));

    let mut prefix = [0u8; 33];
    let mut enc: *mut DstuFileEncryptor = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_secretstream_file_encryptor_new(key, prefix.as_mut_ptr(), &mut enc) },
        DstuStatus::DSTU_OK
    );
    header.copy_from_slice(&prefix[1..]);
    let subkey = initial_subkey(&key_bytes, &header);
    assert!(!secret_survives_free(
        "file encryptor",
        enc,
        &subkey,
        dstu_secretstream_file_encryptor_free
    ));
    let dec = unsafe { dstu_secretstream_file_decryptor_new(key) };
    assert!(!secret_survives_free(
        "file decryptor",
        dec,
        &key_bytes,
        dstu_secretstream_file_decryptor_free
    ));
    unsafe { dstu_secretstream_key_free(key) };
}

/// Negative control for `secret_survives_free`: a plain box keeps its bytes.
#[test]
fn negative_control_a_plain_box_keeps_its_secret() {
    unsafe extern "C" fn free_plain(ptr: *mut [u8; 40]) {
        drop(unsafe { Box::from_raw(ptr) });
    }
    let secret: [u8; 32] = std::array::from_fn(|i| i.to_le_bytes()[0] + 1);
    let mut plain = [0u8; 40];
    plain[5..37].copy_from_slice(&secret);
    let ptr = Box::into_raw(Box::new(plain));
    assert!(secret_survives_free("plain box", ptr, &secret, free_plain));
}

#[test]
fn auth_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuAuthKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_auth_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("auth_key", ptr, dstu_auth_key_free);
}

#[test]
fn secretbox_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuSecretboxKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_secretbox_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("secretbox_key", ptr, dstu_secretbox_key_free);
}

#[test]
fn sign_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuSigningKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_sign_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("sign_key", ptr, dstu_sign_key_free);
}

#[test]
fn stream_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuStreamKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_stream_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("stream_key", ptr, dstu_stream_key_free);
}

#[test]
fn secretstream_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuSecretstreamKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_secretstream_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("secretstream_key", ptr, dstu_secretstream_key_free);
}

#[test]
fn sign257_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuSigningKey257 = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_sign257_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("sign257", ptr, dstu_sign257_key_free);
}

#[test]
fn sign431_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuSigningKey431 = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_sign431_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("sign431", ptr, dstu_sign431_key_free);
}

#[test]
fn kdf_master_key_free_zeroizes_backing_memory() {
    let mut ptr: *mut DstuKdfMasterKey = std::ptr::null_mut();
    assert_eq!(
        unsafe { dstu_kdf_master_key_generate(&mut ptr) },
        DstuStatus::DSTU_OK
    );
    assert_free_zeroizes("kdf_master", ptr, dstu_kdf_master_key_free);
}

/// Negative control (proves this harness can actually detect a non-zeroized free, not just that
/// it never fails): a plain `Box<[u8; 64]>` filled with a non-zero pattern has no zeroize-on-drop
/// behavior at all, so its freed backing memory must NOT read back as all-zero.
#[test]
fn negative_control_plain_box_free_is_not_zeroized() {
    let _guard = CAPTURE_WINDOW.lock().unwrap_or_else(|e| e.into_inner());
    let boxed: Box<[u8; 64]> = Box::new([0xAB; 64]);
    let ptr = Box::into_raw(boxed);

    CAPTURE_FIRED.store(false, Ordering::SeqCst);
    CAPTURED_ALL_ZERO.store(false, Ordering::SeqCst);
    TARGET_PTR.store(ptr as usize, Ordering::SeqCst);
    drop(unsafe { Box::from_raw(ptr) });
    TARGET_PTR.store(0, Ordering::SeqCst);

    assert!(
        CAPTURE_FIRED.load(Ordering::SeqCst),
        "harness didn't observe the dealloc at all"
    );
    assert!(
        !CAPTURED_ALL_ZERO.load(Ordering::SeqCst),
        "harness reported all-zero for a value with no zeroize-on-drop behavior - the harness \
         itself is broken, not proving anything about real key types"
    );
}
