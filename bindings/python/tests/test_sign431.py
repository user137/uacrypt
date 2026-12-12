"""`crypto_sign431` (DSTU 4145 `m=431`) - `m=431` sibling of `crypto_sign` (T-338).
Correctness (round trip, determinism of the nonce derivation), rejection (wrong message/wrong
key), misuse (invalid signing key - zero/out-of-range, wrong-length verifying key/signature).
"""

import dstu_core as d
import pytest


def test_sign_verify_round_trips() -> None:
    signing_key = d.sign431_keygen()
    verifying_key = d.sign431_verifying_key(signing_key)
    message = b"a message whose origin and integrity matter"
    signature = d.sign431_message(signing_key, message)
    assert d.sign431_verify(verifying_key, message, signature)


def test_signing_is_deterministic() -> None:
    signing_key = d.sign431_keygen()
    message = b"same message every time"
    assert d.sign431_message(signing_key, message) == d.sign431_message(
        signing_key, message
    )


def test_wrong_message_is_rejected() -> None:
    signing_key = d.sign431_keygen()
    verifying_key = d.sign431_verifying_key(signing_key)
    signature = d.sign431_message(signing_key, b"original message")
    assert not d.sign431_verify(verifying_key, b"a different message", signature)


def test_wrong_key_is_rejected() -> None:
    signing_key = d.sign431_keygen()
    other_verifying_key = d.sign431_verifying_key(d.sign431_keygen())
    message = b"message"
    signature = d.sign431_message(signing_key, message)
    assert not d.sign431_verify(other_verifying_key, message, signature)


def test_zero_signing_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        d.sign431_verifying_key(bytes(54))


def test_wrong_length_signing_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        d.sign431_message(b"too short", b"message")


def test_wrong_length_verifying_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        d.sign431_verify(b"too short", b"message", bytes(108))


def test_wrong_length_signature_is_rejected() -> None:
    signing_key = d.sign431_keygen()
    verifying_key = d.sign431_verifying_key(signing_key)
    with pytest.raises(ValueError):
        d.sign431_verify(verifying_key, b"message", b"too short")
