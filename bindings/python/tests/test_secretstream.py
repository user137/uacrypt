"""`crypto_secretstream` - both the low-level `SecretStreamPushState`/`PullState` (step 2) and the
file-like `SecretStreamEncryptor`/`SecretStreamDecryptor` pipeline (step 3, D-118). Three
categories per D-64/D-65: correctness (round trip across chunk-boundary sizes, plus real
byte-for-byte interop with `uacrypt encrypt`/`decrypt`'s own wire format), rejection (tamper,
oversized chunk, trailing data), misuse (wrong-length key, write-after-close).
"""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path

import dstu_core as d
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_UACRYPT_CANDIDATES = [
    _REPO_ROOT / "target" / "debug" / "uacrypt.exe",
    _REPO_ROOT / "target" / "release" / "uacrypt.exe",
    _REPO_ROOT / "target" / "debug" / "uacrypt",
    _REPO_ROOT / "target" / "release" / "uacrypt",
]


def _find_uacrypt() -> Path | None:
    for candidate in _UACRYPT_CANDIDATES:
        if candidate.is_file():
            return candidate
    return None


@pytest.mark.parametrize(
    "size",
    [0, 1, 100, 8 * 1024, 8 * 1024 + 1, 8 * 1024 * 3, 8 * 1024 * 3 + 777],
)
def test_round_trip_across_chunk_boundaries(size: int) -> None:
    key = d.secretstream_keygen()
    plaintext = os.urandom(size)

    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        step = 777
        for i in range(0, len(plaintext), step):
            enc.write(plaintext[i : i + step])

    encrypted = out.getvalue()
    with d.SecretStreamDecryptor(key, io.BytesIO(encrypted)) as dec:
        assert dec.read_all() == plaintext


@pytest.mark.skipif(
    _find_uacrypt() is None, reason="uacrypt binary not built (cargo build -p uacrypt)"
)
def test_interop_with_uacrypt_cli(tmp_path: Path) -> None:
    """A file this binding encrypts is decryptable by `uacrypt decrypt`, and vice versa - the
    concrete claim `docs/bindings-strategy.md`'s T-49 step 3 entry makes about the wire format."""
    uacrypt = _find_uacrypt()
    assert uacrypt is not None

    key = d.secretstream_keygen()
    raw_key_path = tmp_path / "key.bin"
    raw_key_path.write_bytes(key)
    # uacrypt reads typed key files (D-212): convert the raw key once.
    key_path = tmp_path / "key.txt"
    subprocess.run(
        [
            str(uacrypt),
            "key-import",
            "--kind",
            "symmetric",
            "--in",
            str(raw_key_path),
            "--out",
            str(key_path),
        ],
        check=True,
    )
    plaintext = os.urandom(8 * 1024 * 2 + 555)
    plain_path = tmp_path / "plain.bin"
    plain_path.write_bytes(plaintext)

    py_encrypted_path = tmp_path / "py_encrypted.bin"
    with py_encrypted_path.open("wb") as f, d.SecretStreamEncryptor(key, f) as enc:
        enc.write(plaintext)

    uacrypt_decrypted_path = tmp_path / "uacrypt_decrypted.bin"
    subprocess.run(
        [
            str(uacrypt),
            "decrypt",
            "--key",
            str(key_path),
            "--in",
            str(py_encrypted_path),
            "--out",
            str(uacrypt_decrypted_path),
        ],
        check=True,
    )
    assert uacrypt_decrypted_path.read_bytes() == plaintext

    uacrypt_encrypted_path = tmp_path / "uacrypt_encrypted.bin"
    subprocess.run(
        [
            str(uacrypt),
            "encrypt",
            "--key",
            str(key_path),
            "--in",
            str(plain_path),
            "--out",
            str(uacrypt_encrypted_path),
        ],
        check=True,
    )
    with (
        uacrypt_encrypted_path.open("rb") as src,
        d.SecretStreamDecryptor(key, src) as dec,
    ):
        assert dec.read_all() == plaintext


def test_tampered_chunk_is_rejected() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"secret message")
    data = bytearray(out.getvalue())
    data[-1] ^= 1  # last byte of the Final chunk's auth tag
    with (
        pytest.raises(d.DstuError),
        d.SecretStreamDecryptor(key, io.BytesIO(bytes(data))) as dec,
    ):
        dec.read_all()


def test_truncated_stream_is_rejected() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"x" * 20000)
    truncated = out.getvalue()[:100]
    with (
        pytest.raises(d.DstuError),
        d.SecretStreamDecryptor(key, io.BytesIO(truncated)) as dec,
    ):
        dec.read_all()


def test_reading_again_after_a_truncation_error_still_fails() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"x" * 20000)
    dec = d.SecretStreamDecryptor(key, io.BytesIO(out.getvalue()[:100]))
    with pytest.raises(d.DstuError):
        dec.read_all()
    with pytest.raises((d.DstuError, ValueError)):
        dec.read_all()


# T-224: the values a signed 32-bit reader would see as negative are refused too.
@pytest.mark.parametrize("declared", [8193, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF])
def test_oversized_declared_chunk_length_is_rejected(declared: int) -> None:
    key = d.secretstream_keygen()
    malicious = bytes([2]) + bytes(32) + bytes([0x03]) + declared.to_bytes(4, "little")
    with (
        pytest.raises(d.DstuError, match="too large"),
        d.SecretStreamDecryptor(key, io.BytesIO(malicious)) as dec,
    ):
        dec.read_all()


def test_trailing_data_after_final_is_rejected() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"msg")
    data = out.getvalue() + b"unexpected trailing bytes"
    with (
        pytest.raises(d.DstuError, match="trailing"),
        d.SecretStreamDecryptor(key, io.BytesIO(data)) as dec,
    ):
        dec.read_all()


def test_exception_mid_write_leaves_stream_unfinalized() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with pytest.raises(RuntimeError), d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"chunk one")
        raise RuntimeError("simulated failure mid-stream")

    with (
        pytest.raises(d.DstuError),
        d.SecretStreamDecryptor(key, io.BytesIO(out.getvalue())) as dec,
    ):
        dec.read_all()


def test_wrong_length_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        d.SecretStreamPushState(b"too short")


def test_write_after_close_is_rejected() -> None:
    key = d.secretstream_keygen()
    out = io.BytesIO()
    enc = d.SecretStreamEncryptor(key, out)
    enc.write(b"data")
    enc.close()
    with pytest.raises(ValueError):
        enc.write(b"more data")


def test_truncated_auth_tag_prefix_is_rejected() -> None:
    # T-238: an 8-byte prefix of a real tag used to verify through the core's 8..=32 range.
    key = d.secretstream_keygen()
    push = d.SecretStreamPushState(key)
    ciphertext, auth_tag = push.push(d.SECRETSTREAM_TAG_FINAL, b"secret")
    pull = d.SecretStreamPullState(key, push.header)
    # A tag of the wrong length is a wrong-length argument (T-335's categories), like a key.
    with pytest.raises(ValueError, match="length"):
        pull.pull(d.SECRETSTREAM_TAG_FINAL, ciphertext, auth_tag[:8])
    assert not pull.is_finalized()


_SHARED_VECTORS = (
    _REPO_ROOT
    / "crates"
    / "dstu-core"
    / "tests"
    / "vectors"
    / "secretstream-file"
    / "v2.json"
)
_EXPECTED_MESSAGE = {
    "unsupported_version": "unsupported stream format version",
    "bad_chunk_length": "non-final chunk",
    "truncated": "truncated",
    "auth": "authentication failed",
    "trailing_data": "trailing data",
    "oversized_chunk": "chunk too large",
    "unknown_tag": "unrecognized chunk tag",
}


def _shared_cases() -> list[dict[str, str]]:
    cases: list[dict[str, str]] = json.loads(
        _SHARED_VECTORS.read_text(encoding="utf-8")
    )["cases"]
    return cases


@pytest.mark.parametrize("case", _shared_cases(), ids=lambda c: c["name"])
def test_shared_stream_file_vectors(case: dict[str, str]) -> None:
    """D-208: the same files every reader (uacrypt and all 8 bindings) is tested against."""
    vectors = json.loads(_SHARED_VECTORS.read_text(encoding="utf-8"))
    key = bytes.fromhex(vectors["key_hex"])
    data = io.BytesIO(bytes.fromhex(case["file_hex"]))
    if case["expect"] == "ok":
        with d.SecretStreamDecryptor(key, data) as dec:
            assert dec.read_all() == bytes.fromhex(case["plaintext_hex"])
    else:
        with pytest.raises(d.DstuError, match=_EXPECTED_MESSAGE[case["expect"]]):
            d.SecretStreamDecryptor(key, data).read_all()


def test_encryptor_writes_the_format_version_first() -> None:
    out = io.BytesIO()
    with d.SecretStreamEncryptor(d.secretstream_keygen(), out) as enc:
        enc.write(b"x")
    assert out.getvalue()[0] == 2


def test_one_large_write_equals_many_small_writes() -> None:
    """T-276's shape: one write of the whole message and many small writes give files that
    decrypt to the same plaintext, and the large write is cut by offset (linear time)."""
    key = d.secretstream_keygen()
    message = bytes(range(256)) * (3 * 8192 // 256 + 7)
    big, small = io.BytesIO(), io.BytesIO()
    with d.SecretStreamEncryptor(key, big) as enc:
        enc.write(message)
    with d.SecretStreamEncryptor(key, small) as enc:
        for i in range(0, len(message), 1000):
            enc.write(message[i : i + 1000])
    for data in (big.getvalue(), small.getvalue()):
        assert d.SecretStreamDecryptor(key, io.BytesIO(data)).read_all() == message


def test_trailing_data_never_yields_the_final_chunk() -> None:
    """T-284: the Final chunk's plaintext is released only once the input ends right after it."""
    key = d.secretstream_keygen()
    out = io.BytesIO()
    with d.SecretStreamEncryptor(key, out) as enc:
        enc.write(b"A" * 8192 + b"last")
    dec = d.SecretStreamDecryptor(key, io.BytesIO(out.getvalue() + b"x"))
    assert next(dec) == b"A" * 8192
    with pytest.raises(d.DstuError, match="trailing data"):
        next(dec)


@pytest.mark.parametrize("number", [256, -1, 2**70])
def test_a_number_out_of_range_is_an_argument_error(number: int) -> None:
    push = d.SecretStreamPushState(d.secretstream_keygen())
    pull = d.SecretStreamPullState(d.secretstream_keygen(), push.header)
    with pytest.raises(ValueError, match="tag is out of range"):
        push.push(number, b"x")
    with pytest.raises(ValueError, match="tag_byte is out of range"):
        pull.pull(number, b"x", bytes(16))
    with pytest.raises(ValueError, match="strength is out of range"):
        d.pwhash_derive_key(b"pw", bytes(16), number)
