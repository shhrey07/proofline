#!/usr/bin/env python3
"""Run the PROOFLINE benchmark suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofline.cli import match_osv


def run_case(case_dir: Path) -> dict:
    req = case_dir / "requirements.txt"
    osv = case_dir / "osv.json"
    expected_file = case_dir / "expected.json"

    if not req.exists() or not osv.exists() or not expected_file.exists():
        return {"case": case_dir.name, "status": "skipped", "reason": "missing required files"}

    with expected_file.open() as f:
        expected = json.load(f)

    records = match_osv(req, osv)

    result = {
        "case": case_dir.name,
        "status": "passed",
        "records": len(records),
        "expected_records": expected.get("records", 0),
        "matches": [],
    }

    if len(records) != expected.get("records", 0):
        result["status"] = "failed"
        result["reason"] = f"record count mismatch: got {len(records)}, expected {expected.get('records', 0)}"
        return result

    for record in records:
        match = record["assessment"]["dependencyMatch"]
        result["matches"].append(match)
        if match != expected.get("match"):
            result["status"] = "failed"
            result["reason"] = f"match mismatch: got {match}, expected {expected.get('match')}"

    return result


def main() -> int:
    benchmark_dir = Path(__file__).parent / "cases"
    if not benchmark_dir.exists():
        print("Benchmark cases directory not found", file=sys.stderr)
        return 1

    cases = sorted([d for d in benchmark_dir.iterdir() if d.is_dir()])
    if not cases:
        print("No benchmark cases found", file=sys.stderr)
        return 1

    results = []
    passed = 0
    failed = 0
    skipped = 0

    for case_dir in cases:
        result = run_case(case_dir)
        results.append(result)
        if result["status"] == "passed":
            passed += 1
            print(f"PASS  {case_dir.name}")
        elif result["status"] == "failed":
            failed += 1
            print(f"FAIL  {case_dir.name}: {result.get('reason', 'unknown')}")
        else:
            skipped += 1
            print(f"SKIP  {case_dir.name}: {result.get('reason', 'unknown')}")

    print()
    print(f"Total: {len(cases)}, Passed: {passed}, Failed: {failed}, Skipped: {skipped}")

    if failed > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
