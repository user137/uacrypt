"""`randombytes` - returns the requested length, two calls are not identical, and a size no buffer
can have is an ordinary error.
"""

import dstu_core as d
import pytest


def test_returns_requested_length() -> None:
    assert len(d.randombytes_buf(32)) == 32


def test_zero_length_returns_empty() -> None:
    assert d.randombytes_buf(0) == b""


def test_two_calls_are_not_identical() -> None:
    assert d.randombytes_buf(32) != d.randombytes_buf(32)


def test_an_impossible_size_is_a_value_error() -> None:
    for size in (2**62, 2**63):
        with pytest.raises(ValueError):
            d.randombytes_buf(size)
