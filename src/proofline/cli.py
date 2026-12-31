"""Command-line tools for local, evidence-preserving vulnerability triage."""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)$")
_RECORD_NAMESPACE = uuid.UUID("d6c267cc-a45a-4f67-af78-9b75f0460b54")


class InputError(Exception):
    """Raised when an input uses a format outside the supported subset."""


def _load_json(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as source:
            return json.load(source)
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc


def _read_requirements(path: Path) -> dict[str, tuple[str, str]]:
    """Read pinned PEP 508-free requirements, keyed by normalized name."""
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


def _version_key(value: str) -> Version | None:
    try:
        return Version(value)
    except InvalidVersion:
        return None


def _record_id(vulnerability_id: str, name: str, version: str) -> str:
    key = f"{vulnerability_id}\0pypi\0{canonicalize_name(name)}\0{version}"
    return f"urn:uuid:{uuid.uuid5(_RECORD_NAMESPACE, key)}"


def _match_status(affected: dict[str, Any], pinned_version: str) -> str:
    versions = affected.get("versions", [])
    ranges = affected.get("ranges", [])
    if not isinstance(versions, list) or not isinstance(ranges, list):
        return "unknown"
    saw_unparseable_version = False
    exact_match = False
    for affected_version in versions:
        if not isinstance(affected_version, str):
            saw_unparseable_version = True
            continue
        parsed = _version_key(affected_version)
        if parsed is None:
            saw_unparseable_version = True
        elif parsed == Version(pinned_version):
            exact_match = True
    if saw_unparseable_version:
        return "unknown"
    if exact_match:
        return "matched"
    pinned = Version(pinned_version)
    for r in ranges:
        if not isinstance(r, dict):
            return "unknown"
        if r.get("type") != "ECOSYSTEM":
            return "unknown"
        events = r.get("events", [])
        if not isinstance(events, list):
            return "unknown"
        introduced: Version | None = None
        fixed: Version | None = None
        for event in events:
            if not isinstance(event, dict):
                return "unknown"
            if "introduced" in event:
                val = event["introduced"]
                if isinstance(val, str):
                    introduced = _version_key(val)
                    if introduced is None:
                        return "unknown"
            if "fixed" in event:
                val = event["fixed"]
                if isinstance(val, str):
                    fixed = _version_key(val)
                    if fixed is None:
                        return "unknown"
        if introduced is not None and fixed is not None:
            if introduced <= pinned < fixed:
                return "matched"
            return "not_affected"
        if introduced is not None:
            if introduced <= pinned:
                return "matched"
            return "not_affected"
        if fixed is not None:
            if pinned < fixed:
                return "matched"
            return "not_affected"
    if versions:
        return "not_affected"
    return "unknown"


def _make_record(
    vulnerability_id: str,
    package_name: str,
    version: str,
    dependency_match: str,
    affected: dict[str, Any],
) -> dict[str, Any]:
    subject: dict[str, Any] = {
        "vulnerabilityId": vulnerability_id,
        "package": {
            "name": package_name,
            "ecosystem": "PyPI",
            "purl": f"pkg:pypi/{canonicalize_name(package_name)}@{version}",
        },
        "version": version,
    }
    symbols = affected.get("symbols", [])
    if isinstance(symbols, list) and symbols and isinstance(symbols[0], str):
        subject["vulnerableSymbol"] = symbols[0]

    return {
        "ovfVersion": "0.1",
        "recordId": _record_id(vulnerability_id, package_name, version),
        "createdAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subject": subject,
        "assessment": {
            "dependencyMatch": dependency_match,
            "reachability": {"status": "not_assessed", "evidence": []},
            "verification": {"status": "not_attempted", "evidence": []},
        },
        "producer": {"name": "proofline", "version": "0.1.0.dev0"},
    }


def match_osv(requirements_path: Path, osv_path: Path) -> list[dict[str, Any]]:
    packages = _read_requirements(requirements_path)
    document = _load_json(osv_path)
    if not isinstance(document, dict) or not isinstance(document.get("vulns", []), list):
        raise InputError("OSV input must be an object with a 'vulns' array")

    records: list[dict[str, Any]] = []
    for vulnerability in document.get("vulns", []):
        if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("id"), str):
            raise InputError("each OSV vulnerability must have a string 'id'")
        vulnerability_id = vulnerability["id"]
        affected_packages = vulnerability.get("affected", [])
        if not isinstance(affected_packages, list):
            raise InputError(f"OSV entry {vulnerability_id} has an invalid 'affected' field")
        for affected in affected_packages:
            if not isinstance(affected, dict):
                raise InputError(f"OSV entry {vulnerability_id} has an invalid affected item")
            package = affected.get("package")
            if not isinstance(package, dict) or package.get("ecosystem") != "PyPI":
                continue
            name = package.get("name")
            if not isinstance(name, str):
                raise InputError(f"OSV entry {vulnerability_id} has an invalid package name")
            pinned = packages.get(canonicalize_name(name))
            if pinned is None:
                continue
            pinned_name, version = pinned
            records.append(
                _make_record(
                    vulnerability_id,
                    pinned_name,
                    version,
                    _match_status(affected, version),
                    affected,
                )
            )
    return records


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proofline")
    subparsers = parser.add_subparsers(dest="command", required=True)
    match_parser = subparsers.add_parser(
        "match", help="match pinned PyPI requirements against local OSV JSON"
    )
    match_parser.add_argument("--requirements", type=Path, required=True)
    match_parser.add_argument("--osv", type=Path, required=True)
    match_parser.add_argument("--out", type=Path, required=True)
    return parser


def main() -> int:
    args = _parser().parse_args()
    try:
        if args.out.resolve() in {args.requirements.resolve(), args.osv.resolve()}:
            raise InputError("--out must be different from both input files")
        records = match_osv(args.requirements, args.osv)
        lines = (json.dumps(record, separators=(",", ":")) for record in records)
        args.out.write_text("\n".join(lines) + ("\n" if records else ""), encoding="utf-8")
    except (InputError, OSError) as exc:
        print(f"proofline: error: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {len(records)} OVF record(s) to {args.out}")
    print("Reachability and verification remain unassessed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
