"""Tests for the local matcher CLI."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from proofline.cli import match_osv, _read_requirements


def _write_temp(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def test_read_requirements_valid_pins() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        _write_temp(req, "requests==2.31.0\nurllib3==1.26.18\n")
        pkgs = _read_requirements(req)
        assert pkgs["requests"] == ("requests", "2.31.0")
        assert pkgs["urllib3"] == ("urllib3", "1.26.18")


def test_read_requirements_rejects_unpinned() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        _write_temp(req, "requests>=2.31.0\n")
        with pytest.raises(Exception, match=r"only exact pins like package==1.2.3 are supported"):
            _read_requirements(req)


def test_match_exact_version() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"
        out = Path(tmp) / "out.jsonl"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-001",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "versions": ["1.2.3"],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 1
        assert records[0]["subject"]["version"] == "1.2.3"
        assert records[0]["assessment"]["dependencyMatch"] == "matched"
        assert records[0]["assessment"]["reachability"]["status"] == "not_assessed"
        assert records[0]["assessment"]["verification"]["status"] == "not_attempted"


def test_match_with_poetry_lock() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "poetry.lock"
        osv = Path(tmp) / "osv.json"

        _write_temp(
            lock,
            """
[[package]]
name = "example-lib"
version = "1.2.3"
""",
        )
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-007",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "versions": ["1.2.3"],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(lock, osv)
        assert len(records) == 1
        assert records[0]["subject"]["version"] == "1.2.3"
        assert records[0]["assessment"]["dependencyMatch"] == "matched"


def test_match_not_affected_version() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-002",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "versions": ["1.2.1", "1.2.2"],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 1
        assert records[0]["assessment"]["dependencyMatch"] == "not_affected"


def test_match_range_introduced_only() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-003",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}]}],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 1
        assert records[0]["assessment"]["dependencyMatch"] == "matched"


def test_match_unknown_when_range_and_unparseable() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-005",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "versions": ["1.2.3", 123],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 1
        assert records[0]["assessment"]["dependencyMatch"] == "unknown"


def test_match_range_fixed_only() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-006",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example-lib"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.3.0"}]}],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 1
        assert records[0]["assessment"]["dependencyMatch"] == "matched"


def test_match_skips_non_pypi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"

        _write_temp(req, "example-lib==1.2.3\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "EXAMPLE-004",
                            "affected": [
                                {
                                    "package": {"ecosystem": "npm", "name": "example-lib"},
                                    "versions": ["1.2.3"],
                                }
                            ],
                        }
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 0


def test_output_is_json_lines() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        osv = Path(tmp) / "osv.json"
        out = Path(tmp) / "out.jsonl"

        _write_temp(req, "a==1.0.0\nb==2.0.0\n")
        _write_temp(
            osv,
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "VULN-1",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "a"},
                                    "versions": ["1.0.0"],
                                }
                            ],
                        },
                        {
                            "id": "VULN-2",
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "b"},
                                    "versions": ["2.0.0"],
                                }
                            ],
                        },
                    ]
                }
            ),
        )

        records = match_osv(req, osv)
        assert len(records) == 2
        out.write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n", encoding="utf-8")

        lines = out.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        for line in lines:
            json.loads(line)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
