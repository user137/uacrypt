//! Tests for `dstu_core::crypto_secretstream` (`docs/TASKS.md` T-40/T-70, `docs/DECISIONS.md` D-68) - a
//! from-scratch chunked/streaming AEAD construction over `hazmat::kalyna_gcm::Kalyna256_256Gcm` +
//! `hazmat::kupyna_kmac::Kupyna256Kmac`, no DSTU streaming-AEAD standard exists so there is no
//! oracle vector for this construction, ever - verification here is round-trip, tamper (D-64), and
//! misuse (D-65) coverage plus a property test, the same posture `crypto_kdf` (D-45) already
//! established for a from-scratch construction with nothing to check against.

#![cfg(feature = "std")]

use dstu_core::crypto_secretstream::{
    Key, PullState, PushState, SecretstreamError, Tag, FORMAT_VERSION,
};
use dstu_core::hazmat::kalyna_gcm::Kalyna256_256Gcm;
use dstu_core::hazmat::kupyna_kmac::Kupyna256Kmac;
use proptest::prelude::*;

const TAG_LEN: usize = 16;
const BLOCK_LEN: usize = 32;

/// `ciphertext || 80 00..` up to the next 32-byte Kalyna-256 block boundary (a full block if already
/// aligned) - `hazmat::kalyna_gcm`'s own ciphertext padding (D-56 divergence 2), which shares a
/// tag with the unpadded ciphertext unless the true length is bound in separately (T-232/F-01).
fn with_gcm_padding(ciphertext: &[u8]) -> Vec<u8> {
    let mut extended = ciphertext.to_vec();
    extended.push(0x80);
    extended.resize(
        ciphertext.len() + BLOCK_LEN - ciphertext.len() % BLOCK_LEN,
        0,
    );
    extended
}

/// Pulls `ciphertext` as the stream's first chunk.
fn pull_first(
    key: &Key,
    header: &[u8; 32],
    tag: Tag,
    ciphertext: &[u8],
    auth_tag: &[u8],
) -> Result<Tag, SecretstreamError> {
    let mut pull = PullState::init(key, header);
    let mut out = vec![0u8; ciphertext.len()];
    pull.pull(tag.to_byte(), ciphertext, auth_tag, &mut out)
}

fn push_one(key: &Key, tag: Tag, plaintext: &[u8]) -> ([u8; 32], Vec<u8>, [u8; TAG_LEN]) {
    let (mut state, header) =
        PushState::init(key).expect("OS CSPRNG available in test environment");
    let mut ciphertext = vec![0u8; plaintext.len()];
    let auth_tag = state
        .push(tag, plaintext, &mut ciphertext)
        .expect("first push on a fresh state cannot fail");
    (header, ciphertext, auth_tag)
}

/// Builds a stream's first chunk (`Final`, counter 0) by hand from a given initial subkey, following
/// the module doc's IV and AAD layout - independent of `PushState`, so the derivation under test is
/// not just echoed back.
fn first_final_chunk_under(subkey: &[u8; 32], plaintext: &[u8]) -> (Vec<u8>, [u8; TAG_LEN]) {
    let cipher = Kalyna256_256Gcm::new(subkey);
    let iv = [0u8; 32];
    let mut aad = [0u8; 17];
    aad[8] = Tag::Final.to_byte();
    aad[9..].copy_from_slice(&(plaintext.len() as u64).to_le_bytes());
    let mut ciphertext = vec![0u8; plaintext.len()];
    let full = cipher
        .encrypt(&iv, &aad, plaintext, &mut ciphertext)
        .expect("non-empty AAD");
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    (ciphertext, tag)
}

/// D-208: the initial subkey is `Kupyna256Kmac(key, "DSTU-secretstream-v2" || header)`, so the
/// stream-file version byte is bound into every tag (a flipped version never opens, as D-202 does
/// for the secretbox/box blobs).
#[test]
fn initial_subkey_is_derived_with_the_versioned_label() {
    let key_bytes = [0x5a; 32];
    let header = [0xc3; 32];
    let mut message = b"DSTU-secretstream-v2".to_vec();
    message.extend_from_slice(&header);
    let subkey = Kupyna256Kmac::mac(&key_bytes, &message).expect("32-byte key");
    let (ciphertext, tag) = first_final_chunk_under(&subkey, b"versioned");

    let mut pull = PullState::init(&Key::from_bytes(key_bytes), &header);
    let mut plaintext = vec![0u8; ciphertext.len()];
    let read = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut plaintext)
        .expect("chunk built under the versioned subkey");
    assert_eq!(read, Tag::Final);
    assert_eq!(plaintext, b"versioned");
    assert_eq!(FORMAT_VERSION, 2);
}

/// The pre-D-208 derivation `Kupyna256Kmac(key, header)` (no label) must not open.
#[test]
fn unlabelled_subkey_derivation_does_not_open() {
    let key_bytes = [0x5a; 32];
    let header = [0xc3; 32];
    let subkey = Kupyna256Kmac::mac(&key_bytes, &header).expect("32-byte key");
    let (ciphertext, tag) = first_final_chunk_under(&subkey, b"versioned");

    let mut pull = PullState::init(&Key::from_bytes(key_bytes), &header);
    let mut plaintext = vec![0u8; ciphertext.len()];
    assert!(matches!(
        pull.pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut plaintext),
        Err(SecretstreamError::TagMismatch)
    ));
}

#[test]
fn single_chunk_round_trips() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let plaintext = b"hello dstu secretstream";
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, plaintext);

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; plaintext.len()];
    let read_tag = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect("valid chunk under the right key/header");
    assert_eq!(read_tag, Tag::Final);
    assert_eq!(out, plaintext);
}

#[test]
fn zero_length_final_chunk_round_trips() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, &[]);
    assert!(ciphertext.is_empty());

    let mut pull = PullState::init(&key, &header);
    let mut out: [u8; 0] = [];
    let read_tag = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect("an empty final chunk is a legal, complete stream");
    assert_eq!(read_tag, Tag::Final);
}

#[test]
fn multi_chunk_round_trips() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let chunks: [&[u8]; 3] = [b"chunk one", b"chunk two is longer", b"three"];

    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut records = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let tag = if i == chunks.len() - 1 {
            Tag::Final
        } else {
            Tag::Message
        };
        let mut ciphertext = vec![0u8; chunk.len()];
        let auth_tag = push
            .push(tag, chunk, &mut ciphertext)
            .expect("sequential push on a live state");
        records.push((tag, ciphertext, auth_tag));
    }

    let mut pull = PullState::init(&key, &header);
    for (i, (tag, ciphertext, auth_tag)) in records.iter().enumerate() {
        let mut out = vec![0u8; chunks[i].len()];
        let read_tag = pull
            .pull(tag.to_byte(), ciphertext, auth_tag, &mut out)
            .expect("sequential pull in order");
        assert_eq!(read_tag, *tag);
        assert_eq!(out, chunks[i]);
    }
}

#[test]
fn push_tag_marks_a_boundary_and_is_reported_back() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");

    let mut ct1 = vec![0u8; 5];
    let tag1 = push
        .push(Tag::Push, b"first", &mut ct1)
        .expect("push tag is a normal chunk, just with boundary semantics");
    let mut ct2 = vec![0u8; 6];
    let tag2 = push
        .push(Tag::Final, b"second", &mut ct2)
        .expect("sequential push");

    let mut pull = PullState::init(&key, &header);
    let mut out1 = vec![0u8; 5];
    let read1 = pull
        .pull(Tag::Push.to_byte(), &ct1, &tag1, &mut out1)
        .expect("valid chunk");
    assert_eq!(read1, Tag::Push);
    assert_eq!(out1, b"first");

    let mut out2 = vec![0u8; 6];
    let read2 = pull
        .pull(Tag::Final.to_byte(), &ct2, &tag2, &mut out2)
        .expect("valid chunk");
    assert_eq!(read2, Tag::Final);
    assert_eq!(out2, b"second");
}

#[test]
fn rekey_changes_the_subkey_and_old_subkey_no_longer_decrypts() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");

    let mut ct_before = vec![0u8; 6];
    let tag_before = push
        .push(Tag::Rekey, b"before", &mut ct_before)
        .expect("rekey-tagged push succeeds like any other");
    let mut ct_after = vec![0u8; 5];
    let tag_after = push
        .push(Tag::Final, b"after", &mut ct_after)
        .expect("push after rekey uses the new subkey");

    // A correctly-tracking pull state (rekeys itself after seeing the Rekey tag) decrypts both.
    let mut pull = PullState::init(&key, &header);
    let mut out_before = vec![0u8; 6];
    let read_before = pull
        .pull(
            Tag::Rekey.to_byte(),
            &ct_before,
            &tag_before,
            &mut out_before,
        )
        .expect("valid chunk under the pre-rekey subkey");
    assert_eq!(read_before, Tag::Rekey);
    assert_eq!(out_before, b"before");

    let mut out_after = vec![0u8; 5];
    let read_after = pull
        .pull(Tag::Final.to_byte(), &ct_after, &tag_after, &mut out_after)
        .expect("valid chunk under the post-rekey subkey");
    assert_eq!(read_after, Tag::Final);
    assert_eq!(out_after, b"after");

    // Forward secrecy: a pull state that never processed the Rekey chunk (still on the initial,
    // pre-rekey subkey and counter) must NOT be able to decrypt the post-rekey chunk.
    let mut fresh_pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 5];
    let err = fresh_pull
        .pull(Tag::Final.to_byte(), &ct_after, &tag_after, &mut out)
        .expect_err("counter 0 was never rekeyed - wrong counter and wrong subkey for this chunk");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn wrong_key_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let other = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");

    let mut pull = PullState::init(&other, &header);
    let mut out = vec![0u8; 6];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("wrong key must fail authentication");
    assert!(matches!(err, SecretstreamError::TagMismatch));
    assert_eq!(out, [0u8; 6], "plaintext_out must stay all-zero on failure");
}

#[test]
fn tampered_header_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");
    header[0] ^= 0xFF;

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 6];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("a tampered header derives the wrong subkey, must fail the first chunk");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, mut ciphertext, tag) = push_one(&key, Tag::Final, b"secret");
    ciphertext[0] ^= 0xFF;

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 6];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("tampered ciphertext must fail authentication");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn tampered_tag_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, mut tag) = push_one(&key, Tag::Final, b"secret");
    tag[0] ^= 0xFF;

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 6];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("tampered auth tag must fail authentication");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn flipped_tag_byte_is_rejected() {
    // Flipping FINAL -> MESSAGE (to try to hide truncation from a caller) changes the AAD the
    // tag was computed over, so it must fail the tag check, not silently succeed with the wrong
    // (attacker-chosen) Tag returned.
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 6];
    let err = pull
        .pull(Tag::Message.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("a flipped tag byte must fail authentication, not be silently accepted");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn dropped_interior_chunk_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let chunks: [&[u8]; 3] = [b"one", b"two", b"three"];

    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut records = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let tag = if i == chunks.len() - 1 {
            Tag::Final
        } else {
            Tag::Message
        };
        let mut ciphertext = vec![0u8; chunk.len()];
        let auth_tag = push
            .push(tag, chunk, &mut ciphertext)
            .expect("sequential push");
        records.push((tag, ciphertext, auth_tag));
    }

    // Drop record 1 (the interior "two" chunk) - receiver sees records 0, 2 back to back.
    let mut pull = PullState::init(&key, &header);
    let mut out0 = vec![0u8; chunks[0].len()];
    pull.pull(
        records[0].0.to_byte(),
        &records[0].1,
        &records[0].2,
        &mut out0,
    )
    .expect("first chunk is untouched");

    let mut out2 = vec![0u8; chunks[2].len()];
    let err = pull
        .pull(
            records[2].0.to_byte(),
            &records[2].1,
            &records[2].2,
            &mut out2,
        )
        .expect_err("counter mismatch after a dropped interior chunk must fail authentication");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn swapped_chunks_are_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let chunks: [&[u8]; 2] = [b"first ", b"second"];

    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut records = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let tag = if i == chunks.len() - 1 {
            Tag::Final
        } else {
            Tag::Message
        };
        let mut ciphertext = vec![0u8; chunk.len()];
        let auth_tag = push
            .push(tag, chunk, &mut ciphertext)
            .expect("sequential push");
        records.push((tag, ciphertext, auth_tag));
    }
    records.swap(0, 1);

    let mut pull = PullState::init(&key, &header);
    let mut out0 = vec![0u8; records[0].1.len()];
    let err = pull
        .pull(
            records[0].0.to_byte(),
            &records[0].1,
            &records[0].2,
            &mut out0,
        )
        .expect_err("swapped chunk order must fail authentication (wrong counter)");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn spliced_chunk_from_a_different_stream_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (_header_a, ciphertext_a, tag_a) = push_one(&key, Tag::Final, b"stream a");
    let (header_b, _ciphertext_b, _tag_b) = push_one(&key, Tag::Final, b"stream b");

    // Splice stream A's chunk into stream B's header/subkey context.
    let mut pull = PullState::init(&key, &header_b);
    let mut out = vec![0u8; ciphertext_a.len()];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext_a, &tag_a, &mut out)
        .expect_err("a chunk from a different stream (different header-derived subkey) must fail");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

#[test]
fn truncation_is_detectable_via_finalized_state() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut ciphertext = vec![0u8; 5];
    let tag = push
        .push(Tag::Message, b"never", &mut ciphertext)
        .expect("a Message-tagged chunk, deliberately never followed by Final");

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 5];
    let read_tag = pull
        .pull(Tag::Message.to_byte(), &ciphertext, &tag, &mut out)
        .expect("the chunk itself is valid");
    assert_eq!(read_tag, Tag::Message);
    assert!(
        !pull.is_finalized(),
        "a caller reaching EOF here must be able to detect the stream was never finalized"
    );
}

#[test]
fn push_after_finalized_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, _header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut ciphertext = vec![0u8; 5];
    push.push(Tag::Final, b"final", &mut ciphertext)
        .expect("first push finalizes the state");

    let mut ciphertext2 = vec![0u8; 3];
    let err = push
        .push(Tag::Message, b"any", &mut ciphertext2)
        .expect_err("pushing again after Final must be rejected");
    assert!(matches!(err, SecretstreamError::StreamFinalized));
}

#[test]
fn pull_after_finalized_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"final");

    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 5];
    pull.pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect("first pull finalizes the state");

    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect_err("pulling again after Final must be rejected, even with the same valid record");
    assert!(matches!(err, SecretstreamError::StreamFinalized));
}

#[test]
fn all_zero_key_round_trips_like_any_other_key() {
    let key = Key::from_bytes([0u8; 32]);
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"degenerate key");
    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; ciphertext.len()];
    pull.pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect("an all-zero key is legal, degenerate-but-legal input");
    assert_eq!(out, b"degenerate key");
}

#[test]
fn mismatched_ciphertext_out_length_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, _header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut wrong_len = vec![0u8; 3];
    let err = push
        .push(Tag::Final, b"12345", &mut wrong_len)
        .expect_err("ciphertext_out.len() != plaintext.len() must be rejected");
    assert!(matches!(err, SecretstreamError::InvalidLength));
}

#[test]
fn mismatched_plaintext_out_length_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"12345");
    let mut pull = PullState::init(&key, &header);
    let mut wrong_len = vec![0u8; 2];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut wrong_len)
        .expect_err("plaintext_out.len() != ciphertext.len() must be rejected");
    assert!(matches!(err, SecretstreamError::InvalidLength));
}

/// V5(a), T-232/F-01: `80 00..` appended to a chunk's ciphertext used to verify, on a `Final` and
/// on a non-final chunk alike.
#[test]
fn appended_gcm_padding_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    for tag in [Tag::Final, Tag::Message] {
        let (header, ciphertext, auth_tag) = push_one(&key, tag, b"PAY 100 UAH TO ALICE");
        let extended = with_gcm_padding(&ciphertext);
        assert_eq!(extended.len(), BLOCK_LEN);
        let err = pull_first(&key, &header, tag, &extended, &auth_tag)
            .expect_err("an extended chunk must fail authentication");
        assert!(matches!(err, SecretstreamError::TagMismatch), "{tag:?}");
    }
}

/// V5(b)/V6(b), T-232/F-01: a block-aligned chunk ending in `0x80` with that byte removed used to
/// verify - `uacrypt decrypt` then silently deleted one byte mid-file. Retries until a ciphertext
/// ends in `0x80` (~1/256 per try; 4096 tries miss with probability ~1e-7) - too many GCM calls for
/// Miri.
#[test]
#[cfg_attr(miri, ignore)]
fn truncated_trailing_0x80_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, auth_tag) = (0..4096)
        .map(|_| push_one(&key, Tag::Message, &[0x55; BLOCK_LEN]))
        .find(|(_, ciphertext, _)| ciphertext[BLOCK_LEN - 1] == 0x80)
        .expect("a ciphertext ending in 0x80 within 4096 tries");
    let err = pull_first(
        &key,
        &header,
        Tag::Message,
        &ciphertext[..BLOCK_LEN - 1],
        &auth_tag,
    )
    .expect_err("a shortened chunk must fail authentication");
    assert!(matches!(err, SecretstreamError::TagMismatch));
}

// T-238 (audit F-04): an 8-byte prefix of a real tag used to verify, because `pull` delegated the
// length check to `kalyna_gcm::decrypt`'s DSTU-permitted 8..=32 range.
#[test]
fn truncated_8_byte_auth_tag_prefix_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");
    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; ciphertext.len()];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag[..8], &mut out)
        .expect_err("only a full 16-byte auth tag is accepted");
    assert!(matches!(err, SecretstreamError::InvalidLength));
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn oversized_32_byte_auth_tag_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");
    let mut long_tag = [0u8; 32];
    long_tag[..TAG_LEN].copy_from_slice(&tag);
    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; ciphertext.len()];
    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &long_tag, &mut out)
        .expect_err("only a full 16-byte auth tag is accepted");
    assert!(matches!(err, SecretstreamError::InvalidLength));
}

#[test]
fn unknown_tag_byte_is_rejected() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"secret");
    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; ciphertext.len()];
    let err = pull
        .pull(0x04, &ciphertext, &tag, &mut out)
        .expect_err("tag_byte outside 0..=3 must be rejected");
    assert!(matches!(err, SecretstreamError::UnknownTag));
}

#[test]
fn tag_byte_round_trips_through_to_from_byte() {
    for tag in [Tag::Message, Tag::Push, Tag::Rekey, Tag::Final] {
        assert_eq!(Tag::from_byte(tag.to_byte()), Some(tag));
    }
    assert_eq!(Tag::from_byte(0x04), None);
    assert_eq!(Tag::from_byte(0xFF), None);
}

fn non_final_tag(byte: u8) -> Tag {
    match byte % 3 {
        0 => Tag::Message,
        1 => Tag::Push,
        _ => Tag::Rekey,
    }
}

proptest! {
    #[test]
    fn round_trip_property(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..=512), 1..=8),
        tag_bytes in proptest::collection::vec(any::<u8>(), 8)
    ) {
        let key = Key::generate().expect("OS CSPRNG available in test environment");
        let (mut push, header) = PushState::init(&key).expect("OS CSPRNG available in test environment");

        let mut records = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let tag = if i == chunks.len() - 1 {
                Tag::Final
            } else {
                non_final_tag(tag_bytes[i])
            };
            let mut ciphertext = vec![0u8; chunk.len()];
            let auth_tag = push.push(tag, chunk, &mut ciphertext)
                .expect("sequential push on a live state");
            records.push((tag, ciphertext, auth_tag));
        }

        let mut pull = PullState::init(&key, &header);
        for (i, (tag, ciphertext, auth_tag)) in records.iter().enumerate() {
            let mut out = vec![0u8; chunks[i].len()];
            let read_tag = pull.pull(tag.to_byte(), ciphertext, auth_tag, &mut out)
                .expect("sequential pull in order");
            prop_assert_eq!(read_tag, *tag);
            prop_assert_eq!(&out, &chunks[i]);
        }
        prop_assert!(pull.is_finalized());
    }

    /// T-232/F-01 negative property: a chunk extended with `80 00..` never verifies.
    #[test]
    fn appended_gcm_padding_never_verifies(
        chunk in proptest::collection::vec(any::<u8>(), 0..=256),
        tag_byte in any::<u8>()
    ) {
        let key = Key::generate().expect("OS CSPRNG available in test environment");
        let tag = if tag_byte % 2 == 0 { Tag::Final } else { non_final_tag(tag_byte) };
        let (header, ciphertext, auth_tag) = push_one(&key, tag, &chunk);
        let extended = with_gcm_padding(&ciphertext);
        prop_assert!(pull_first(&key, &header, tag, &extended, &auth_tag).is_err());
    }
}

// T-335: when the caller's arguments are wrong and the state is finished too, the argument error
// comes first (argument, then state, then crypto - `docs/api-spec.md`).
#[test]
fn t335_pull_after_final_reports_a_15_byte_auth_tag_as_invalid_length() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (header, ciphertext, tag) = push_one(&key, Tag::Final, b"final");
    let mut pull = PullState::init(&key, &header);
    let mut out = vec![0u8; 5];
    pull.pull(Tag::Final.to_byte(), &ciphertext, &tag, &mut out)
        .expect("first pull finalizes the state");

    let err = pull
        .pull(Tag::Final.to_byte(), &ciphertext, &tag[..15], &mut out)
        .expect_err("a 15-byte tag is never accepted");
    assert!(matches!(err, SecretstreamError::InvalidLength));
}

#[test]
fn t335_push_after_final_reports_a_wrong_output_length_as_invalid_length() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, _header) =
        PushState::init(&key).expect("OS CSPRNG available in test environment");
    let mut ciphertext = vec![0u8; 5];
    push.push(Tag::Final, b"final", &mut ciphertext)
        .expect("first push finalizes the state");

    let mut short = vec![0u8; 2];
    let err = push
        .push(Tag::Message, b"any", &mut short)
        .expect_err("an output shorter than the plaintext is never accepted");
    assert!(matches!(err, SecretstreamError::InvalidLength));
}

/// A forged chunk must not move the state: the genuine chunk after it opens, and the counter, the
/// subkey (`Rekey`) and the end of the stream (`Final`) are where they would have been.
#[test]
fn a_rejected_chunk_leaves_the_pull_state_as_it_was() {
    let key = Key::generate().expect("OS CSPRNG available in test environment");
    let (mut push, header) = PushState::init(&key).expect("OS CSPRNG available");
    let mut pull = PullState::init(&key, &header);
    for tag in [Tag::Message, Tag::Rekey, Tag::Push, Tag::Final] {
        let mut ciphertext = [0u8; 5];
        let auth_tag = push.push(tag, b"chunk", &mut ciphertext).unwrap();
        let mut forged = ciphertext;
        forged[0] ^= 1;
        let mut out = [0u8; 5];
        for _ in 0..2 {
            assert!(matches!(
                pull.pull(tag.to_byte(), &forged, &auth_tag, &mut out),
                Err(SecretstreamError::TagMismatch)
            ));
        }
        assert!(!pull.is_finalized());
        pull.pull(tag.to_byte(), &ciphertext, &auth_tag, &mut out)
            .unwrap();
        assert_eq!(&out, b"chunk");
    }
    assert!(pull.is_finalized());
}
