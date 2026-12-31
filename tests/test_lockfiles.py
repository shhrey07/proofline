"""Tests for lock file parsers."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from proofline.lockfiles import (
    _read_poetry_lock,
    _read_pip_freeze,
    _read_pip_tools,
    _read_requirements_txt,
    _read_uv_lock,
    detect_format,
    read_lock_file,
)


def _write_temp(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def test_read_requirements_txt() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        _write_temp(req, "requests==2.31.0\nurllib3==1.26.18\n")
        pkgs = _read_requirements_txt(req)
        assert pkgs["requests"] == ("requests", "2.31.0")
        assert pkgs["urllib3"] == ("urllib3", "1.26.18")


def test_read_pip_freeze() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        _write_temp(req, "requests==2.31.0; python_version >= '3.8'\n")
        pkgs = _read_pip_freeze(req)
        assert pkgs["requests"] == ("requests", "2.31.0")


def test_read_poetry_lock() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "poetry.lock"
        _write_temp(
            lock,
            """
[[package]]
name = "requests"
version = "2.31.0"
description = "HTTP library"
""",
        )
        pkgs = _read_poetry_lock(lock)
        assert pkgs["requests"] == ("requests", "2.31.0")


def test_read_uv_lock() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "uv.lock"
        _write_temp(
            lock,
            """
[[package]]
name = "requests"
version = "2.31.0"
""",
        )
        pkgs = _read_uv_lock(lock)
        assert pkgs["requests"] == ("requests", "2.31.0")


def test_read_pip_tools() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        _write_temp(
            req,
            """
requests==2.31.0 \\
    --hash=sha256:abc \\
    --hash=sha256:def
urllib3==1.26.18
""",
        )
        pkgs = _read_pip_tools(req)
        assert pkgs["requests"] == ("requests", "2.31.0")
        assert pkgs["urllib3"] == ("urllib3", "1.26.18")


def test_detect_format() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        assert detect_format(Path(tmp) / "poetry.lock") == "poetry.lock"
        assert detect_format(Path(tmp) / "uv.lock") == "uv.lock"
        assert detect_format(Path(tmp) / "requirements.txt") == "requirements"


def test_read_lock_file_poetry() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "poetry.lock"
        _write_temp(lock, "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n")
        pkgs = read_lock_file(lock)
        assert pkgs["requests"] == ("requests", "2.31.0")


def test_read_lock_file_uv() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "uv.lock"
        _write_temp(lock, "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n")
        pkgs = read_lock_file(lock)
        assert pkgs["requests"] == ("requests", "2.31.0")


def test_read_lock_file_pip_tools() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "requirements.txt"
        _write_temp(
            lock,
            "requests==2.31.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\nurllib3==1.26.18\n",
        )
        pkgs = read_lock_file(lock)
        assert pkgs["requests"] == ("requests", "2.31.0")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
