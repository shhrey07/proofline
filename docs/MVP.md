# PROOFLINE MVP: evidence before automation

## Goal

Test whether a small, transparent evidence model can help developers distinguish dependency matches from findings that have stronger application-specific evidence. The MVP should be useful even when its answer is `inconclusive`.

## First milestone

1. Define the Open Verification Format (OVF) record in [`../ovf/schema/ovf-0.1.schema.json`](../ovf/schema/ovf-0.1.schema.json).
2. Import a local OSV JSON document and match its PyPI package names to exact pins in a requirements file.
3. Emit one OVF v0.1 JSON record per matched package/advisory pair; preserve unsupported version-range decisions as `unknown`.
4. Build a versioned benchmark of Python projects and local fixtures with known expected outcomes.
5. Add application-level reachability analysis only after the benchmark can measure it.
6. Publish benchmark methodology and per-case results before making accuracy claims.

## Explicitly out of scope

- General-purpose exploit generation or execution.
- Testing public or third-party systems.
- Claiming exploitability from a dependency match or call graph alone.
- Universal Python call-graph coverage.
- Multiple language engines, a hosted service, dashboard, or distributed evidence database.
- Automatic production fixes.

## Vocabulary and decision rules

These are separate dimensions; do not collapse them into one confidence score.

| Dimension | Values | Meaning |
| --- | --- | --- |
| Dependency match | `matched`, `not_affected`, `unknown` | Whether the identified package/version is in the advisory's affected range. |
| Reachability | `reachable`, `unreachable`, `inconclusive`, `not_assessed` | Whether the vulnerable symbol can be reached in the analyzed project under the stated analysis method. Static reachability is a code-analysis claim, not a runtime exploit claim. |
| Verification | `confirmed`, `not_reproduced`, `inconclusive`, `not_attempted` | Outcome of a documented, controlled reproduction attempt. `confirmed` requires the expected security-relevant behavior to be observed in a local, controlled fixture or project. |

`not_reproduced` means a particular attempt did not trigger the expected behavior; it does not prove the project is safe. `unreachable` is allowed only when the analysis method can justify that conclusion within its stated coverage. Missing or unsupported language/framework behavior yields `inconclusive` or `not_assessed`.

## Evidence requirements

Every non-`not_assessed` reachability or verification claim must include at least one evidence item describing the method and result. Evidence should identify relevant artifacts by digest where practical. A reproduction record must state the local test reference, environment, prerequisites, and whether the attempt was repeatable. Do not store secrets or private source code in shareable records.

## Benchmark design

The benchmark should include paired cases where possible: a vulnerable case, a patched case, a vulnerable dependency that is not imported, and a dependency whose vulnerable symbol is present but not reachable from the selected application entry point. Each case needs a public source reference, pinned revision, setup instructions, expected labels, and a rationale. Keep fixtures local and deterministic; avoid live targets and network-dependent tests.

Report coverage separately from correctness. Unsupported cases must remain visible in the denominator and be labeled unsupported or inconclusive, rather than silently dropped. Publish the benchmark version and exact command/environment used for each run.

## Acceptance criteria for the first implementation

- A clean checkout can run the documented benchmark with network disabled after dependencies are available.
- Every input finding is accounted for in output, including unsupported and malformed cases.
- Dependency matching, reachability, and verification remain distinct in machine-readable output.
- Every `confirmed` result points to a reproducible local test and captured observation.
- Re-running a case produces the same classification, or reports why it did not.
- Output validates against the checked-in OVF schema.
- No accuracy or performance numbers are published without benchmark version, method, and results.

## Initial engineering choices

Start with Python for the benchmark harness, package metadata handling, and adapters. Add a Rust component only after profiling identifies a stable, performance-sensitive boundary. Keep the OVF document language-neutral and avoid making it depend on PROOFLINE-specific internal types.

## Open questions for an RFC

- Which exact OSV JSON input version and source shape will v0.1 accept?
- How should package identity and version ranges normalize across ecosystems?
- Should evidence artifacts be embedded, referenced by digest, or both?
- Which Python analysis framework and entry-point conventions are in benchmark scope?
- What reproducibility fields are mandatory versus optional for each verification method?
