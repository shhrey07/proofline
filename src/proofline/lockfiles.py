"""Lock file parsers for extracting pinned package versions."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

class InputError(Exception):
    """Raised when an input uses a format outside the supported subset."""

_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)$")
_PIP_FREEZE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)(?:;.*)?$")


def _read_pip_freeze(path: Path) -> dict[str, tuple[str, str]]:
    packages: dict[str, tuple[str, str]] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        match = _PIP_FREEZE.fullmatch(line)
        if not match:
            raise InputError(
                f"{path}:{line_number}: expected pip freeze format package==version"
            )
        name, version_text = match.groups()
        try:
            version = str(Version(version_text))
        except InvalidVersion as exc:
            raise InputError(f"{path}:{line_number}: invalid Python package version") from exc
        normalized_name = canonicalize_name(name)
        if normalized_name in packages:
            raise InputError(f"{path}:{line_number}: duplicate package pin for {name}")
        packages[normalized_name] = (name, version)
    return packages


def _read_requirements_txt(path: Path) -> dict[str, tuple[str, str]]:
    packages: dict[str, tuple[str, str]] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        match = _REQUIREMENT.fullmatch(line)
        if not match:
            raise InputError(
                f"{path}:{line_number}: only exact pins like package==1.2.3 are supported"
            )
        name, version_text = match.groups()
        try:
            version = str(Version(version_text))
        except InvalidVersion as exc:
            raise InputError(f"{path}:{line_number}: invalid Python package version") from exc
        normalized_name = canonicalize_name(name)
        if normalized_name in packages:
            raise InputError(f"{path}:{line_number}: duplicate package pin for {name}")
        packages[normalized_name] = (name, version)
    return packages


def _read_poetry_lock(path: Path) -> dict[str, tuple[str, str]]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"invalid TOML in {path}: {exc}") from exc

    packages: dict[str, tuple[str, str]] = {}
    for package in data.get("package", []):
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        try:
            normalized_version = str(Version(version))
        except InvalidVersion:
            continue
        normalized_name = canonicalize_name(name)
        if normalized_name in packages:
            continue
        packages[normalized_name] = (name, normalized_version)
    return packages


_PIP_TOOLS_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)(\s+--hash=.*)?$")


def _read_pip_tools(path: Path) -> dict[str, tuple[str, str]]:
    """Read a pip-tools output file (requirements.txt with --hash lines)."""
    packages: dict[str, tuple[str, str]] = {}
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc

    # Join lines ending with backslash
    lines = content.splitlines()
    joined_lines = []
    buffer = ""
    for line in lines:
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            joined_lines.append(buffer)
            buffer = ""
    if buffer:
        joined_lines.append(buffer)

    for line_number, line in enumerate(joined_lines, start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("--hash="):
            continue
        match = _PIP_TOOLS_LINE.fullmatch(line)
        if match:
            name, version_text, _ = match.groups()
            try:
                version = str(Version(version_text))
            except InvalidVersion as exc:
                raise InputError(f"{path}:{line_number}: invalid Python package version") from exc
            normalized_name = canonicalize_name(name)
            if normalized_name in packages:
                raise InputError(f"{path}:{line_number}: duplicate package pin for {name}")
            packages[normalized_name] = (name, version)
    return packages


def _read_uv_lock(path: Path) -> dict[str, tuple[str, str]]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"invalid TOML in {path}: {exc}") from exc

    packages: dict[str, tuple[str, str]] = {}
    for package in data.get("package", []):
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        try:
            normalized_version = str(Version(version))
        except InvalidVersion:
            continue
        normalized_name = canonicalize_name(name)
        if normalized_name in packages:
            continue
        packages[normalized_name] = (name, normalized_version)
    return packages


FORMAT_DETECTORS = {
    "poetry.lock": _read_poetry_lock,
    "uv.lock": _read_uv_lock,
}

EXTENSION_MAP = {
    ".txt": "requirements",
    ".lock": "lock",
}


def detect_format(path: Path) -> str:
    """Detect lock file format from filename and content."""
    name = path.name.lower()
    if name in FORMAT_DETECTORS:
        return name
    if name.endswith(".lock"):
        try:
            content = path.read_text(encoding="utf-8")[:500]
        except OSError:
            return "unknown"
        if content.startswith("[package]"):
            return "pip_tools_or_uv"
        if content.strip().startswith("{"):
            try:
                json.loads(content)
                return "npm"  # Not supported but detected
            except json.JSONDecodeError:
                pass
    return "requirements"


def read_lock_file(path: Path) -> dict[str, tuple[str, str]]:
    """Read a lock file and return normalized package name -> (original name, version)."""
    name = path.name.lower()
    if name in FORMAT_DETECTORS:
        return FORMAT_DETECTORS[name](path)

    content = path.read_text(encoding="utf-8")
    if ".lock" in name or path.suffix == ".lock":
        if content.startswith("[package]"):
            return _read_pip_tools(path)
        try:
            data = tomllib.loads(content)
            if "package" in data:
                return _read_poetry_lock(path)
        except tomllib.TOMLDecodeError:
            pass

    if name == "requirements.txt" or path.suffix == ".txt":
        # Check if it's pip-tools format (has continuation lines with --hash)
        if "\\" in content and "--hash=" in content:
            return _read_pip_tools(path)
        return _read_requirements_txt(path)

    return _read_pip_freeze(path)


__all__ = [
    "read_lock_file",
    "detect_format",
    "_read_requirements_txt",
    "_read_poetry_lock",
    "_read_pip_freeze",
    "_read_pip_tools",
    "_read_uv_lock",
]
