"""Every script in examples/ runs, and the files keys_and_files.py makes work in the real uacrypt
(T-349)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_secretstream import _find_uacrypt

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _run_example(name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_EXAMPLES / name), *args],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("name", sorted(p.name for p in _EXAMPLES.glob("*.py")))
def test_example_runs(name: str) -> None:
    result = _run_example(name)
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(
    _find_uacrypt() is None and "CI" not in os.environ,
    reason="uacrypt binary not built (cargo build -p uacrypt)",
)
def test_uacrypt_accepts_the_files_of_keys_and_files(tmp_path: Path) -> None:
    uacrypt = _find_uacrypt()
    assert uacrypt is not None, "CI must build uacrypt first"
    assert _run_example("keys_and_files.py", str(tmp_path)).returncode == 0

    def run(command: str, *args: str) -> None:
        subprocess.run([str(uacrypt), command, *args], cwd=tmp_path, check=True)

    (tmp_path / "pw.txt").write_bytes(b"correct horse battery staple\n")
    run("decrypt", "--key", "symmetric.key", "--in", "report.enc", "--out", "report.1")
    run(
        "decrypt",
        *("--passphrase-file", "pw.txt", "--in", "report.pass", "--out", "report.2"),
    )
    run(
        "box-open", "--key", "box-secret.key", "--in", "report.box", "--out", "report.3"
    )
    run(
        "verify",
        *("--key", "sign-public.key", "--in", "report.bin", "--sig", "report.sig"),
    )

    report = (tmp_path / "report.bin").read_bytes()
    made = ["report.1", "report.2", "report.3", "report.from-pass", "report.from-box"]
    for name in made:
        assert (tmp_path / name).read_bytes() == report, name
    assert not list(tmp_path.glob("*.part"))
    if os.name == "posix":
        for name in ("symmetric.key", "report.from-pass"):
            assert (tmp_path / name).stat().st_mode & 0o777 == 0o600, name


@pytest.mark.parametrize("name", ["symmetric.key", "report.from-pass.part"])
def test_keys_and_files_never_replaces_a_file(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(b"already here")
    assert _run_example("keys_and_files.py", str(tmp_path)).returncode != 0
    assert (tmp_path / name).read_bytes() == b"already here"
