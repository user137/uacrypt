"""T-334(a): every curve-based module's classical security level, checked against the shared
vector `crates/dstu-core/tests/vectors/classical_security_bits.json`, plus the m=163 deprecation:
each `sign_*` call warns, and the m=257/box APIs never do."""

import json
import warnings
from pathlib import Path

import dstu_core as d
import pytest

_VECTOR = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "crates"
        / "dstu-core"
        / "tests"
        / "vectors"
        / "classical_security_bits.json"
    ).read_text(encoding="utf-8")
)


def test_constants_match_the_shared_vector() -> None:
    assert d.SIGN_CLASSICAL_SECURITY_BITS == _VECTOR["sign"]
    assert d.SIGN257_CLASSICAL_SECURITY_BITS == _VECTOR["sign257"]
    assert d.SIGN431_CLASSICAL_SECURITY_BITS == _VECTOR["sign431"]
    assert d.BOX_CLASSICAL_SECURITY_BITS == _VECTOR["box"]
    assert d.BOX384_CLASSICAL_SECURITY_BITS == _VECTOR["box384"]
    assert d.BOX512_CLASSICAL_SECURITY_BITS == _VECTOR["box512"]


def test_an_application_can_enforce_a_minimum() -> None:
    assert d.SIGN_CLASSICAL_SECURITY_BITS < 128
    assert d.SIGN257_CLASSICAL_SECURITY_BITS >= 128
    assert d.SIGN431_CLASSICAL_SECURITY_BITS >= 192


def test_every_m163_function_warns_and_still_works() -> None:
    with pytest.warns(DeprecationWarning, match="m=163"):
        signing_key = d.sign_keygen()
    with pytest.warns(DeprecationWarning, match="sign257"):
        verifying_key = d.sign_verifying_key(signing_key)
    with pytest.warns(DeprecationWarning):
        signature = d.sign_message(signing_key, b"legacy")
    with pytest.warns(DeprecationWarning):
        assert d.sign_verify(verifying_key, b"legacy", signature)


def test_the_warning_points_at_the_caller() -> None:
    with pytest.warns(DeprecationWarning) as record:
        d.sign_keygen()
    assert record[0].filename == __file__


def test_a_rejected_m163_call_still_raises_its_own_error() -> None:
    with pytest.warns(DeprecationWarning), pytest.raises(ValueError):
        d.sign_verifying_key(bytes(21))


def test_m257_and_box_users_see_no_deprecation_warning() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        signing_key = d.sign257_keygen()
        verifying_key = d.sign257_verifying_key(signing_key)
        signature = d.sign257_message(signing_key, b"current")
        assert d.sign257_verify(verifying_key, b"current", signature)
        secret = d.box_keygen()
        sealed = d.box_seal(d.box_public_key(secret), b"current")
        assert d.box_open(secret, sealed) == b"current"
