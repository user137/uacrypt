"""T-335/D-276: this binding against the shared API spec (`crates/dstu-core/tests/vectors/api/`):
every operation and constant exists under its spec name, every old name still works but warns,
and every behavior case gives the spec's outcome and error category (docs/api-spec.md)."""

from __future__ import annotations

import functools
import json
import warnings
from pathlib import Path
from typing import Any

import dstu_core as d
import pytest

_SPEC = (
    Path(__file__).resolve().parents[3]
    / "crates"
    / "dstu-core"
    / "tests"
    / "vectors"
    / "api"
)
_OPS = json.loads((_SPEC / "operations.json").read_text(encoding="utf-8"))
_CASES = json.loads((_SPEC / "behavior.json").read_text(encoding="utf-8"))["cases"]
_NAMES = {op["id"]: op["names"]["python"] for op in _OPS["operations"]}

# docs/api-spec.md: the class each error category raises in Python.
# A call the object's state no longer allows is a ValueError, as on a closed file in the stdlib.
_CATEGORY = {"argument": ValueError, "crypto": d.DstuError, "state": ValueError}


def _resolve(name: str) -> Any:
    obj: Any = d
    for part in name.split("."):
        obj = getattr(obj, part)
    return obj


@pytest.mark.parametrize("op_id", sorted(_NAMES))
def test_every_operation_exists(op_id: str) -> None:
    _resolve(_NAMES[op_id])  # a property (header, prefix) is not callable but exists
    assert _NAMES[op_id].split(".")[0] in d.__all__


@pytest.mark.parametrize("const", _OPS["constants"], ids=lambda c: c["id"])
def test_every_constant_has_the_spec_value(const: dict[str, Any]) -> None:
    assert _resolve(const["names"]["python"]) == const["value"]
    assert const["names"]["python"] in d.__all__


# A loop, not parametrize: between renames the list is empty, and an empty parameter set is
# reported as a skip, which CI treats as a failure.
def test_every_old_name_still_resolves_and_warns() -> None:
    for alias in _OPS["deprecated_aliases"]["python"]:
        with pytest.warns(DeprecationWarning, match=alias["new"].split(".")[-1]):
            old = getattr(d, alias["old"])
        assert old is not None, alias["old"]
        assert alias["old"] not in d.__all__, alias["old"]


def test_the_spec_names_never_warn() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for name in d.__all__:
            getattr(d, name)


def _arg(spec: dict[str, Any], saved: dict[str, Any]) -> Any:
    (kind, value), *_ = spec.items()
    if kind == "hex":
        return bytes.fromhex(value)
    if kind == "fill":
        return bytes([value[0]]) * value[1]
    if kind == "ref":
        return saved[value]
    if kind == "flip":
        b = bytearray(saved[value])
        b[spec["at"]] ^= 1
        return bytes(b)
    if kind == "append":
        return saved[value] + bytes.fromhex(spec["hex"])
    if kind == "int":
        return value
    if kind == "utf8":
        return value.encode()
    if kind == "text":
        return value
    if kind == "tag":
        return getattr(d, f"SECRETSTREAM_TAG_{value.upper()}")
    raise AssertionError(f"unknown argument kind {kind}")


@pytest.mark.parametrize("case", _CASES, ids=lambda c: c["name"])
def test_behavior_case(case: dict[str, Any]) -> None:
    saved: dict[str, Any] = {}
    with warnings.catch_warnings():
        warnings.simplefilter(
            "ignore", DeprecationWarning
        )  # m=163 is deprecated but in the spec
        for step in case["steps"]:
            name = _NAMES[step["op"]]
            if "on" in step:
                obj, member = saved[step["on"]], name.split(".")[-1]
                if callable(getattr(type(obj), member)):
                    fn = getattr(obj, member)
                else:  # a property such as `header`: reading it is the call
                    fn = functools.partial(getattr, obj, member)
            else:
                fn = _resolve(name)
            args = [_arg(a, saved) for a in step["args"]]
            (kind, want), *_ = step["expect"].items()
            if kind == "error":
                with pytest.raises(_CATEGORY[want]) as raised:
                    fn(*args)
                if want in ("argument", "state"):
                    assert not isinstance(raised.value, d.DstuError)
                continue
            got = fn(*args)
            if kind == "returns":
                assert got is want
            elif kind == "equals":
                assert got == _arg(want, saved)
            elif kind == "not_equals":
                assert got != _arg(want, saved)
            elif kind == "length":
                assert len(got) == want
            else:
                assert kind == "ok", f"unknown expectation {kind}"
            if "save" in step:
                saved[step["save"]] = got
