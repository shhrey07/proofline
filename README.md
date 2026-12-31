# PROOFLINE

**Evidence-backed vulnerability verification for software projects.**

PROOFLINE is an early-stage open-source project exploring how to record what is known about a dependency vulnerability in a specific application. It keeps dependency matching, static reachability, and runtime reproduction as separate claims so that one does not silently imply another.

The first milestone is deliberately narrow: define an interoperable evidence record and evaluate Python dependency findings against a reproducible, locally run benchmark.

## Status

Early prototype. The OVF v0.1 draft is described in [`docs/MVP.md`](docs/MVP.md), and the JSON Schema is in [`ovf/schema/ovf-0.1.schema.json`](ovf/schema/ovf-0.1.schema.json). A first local matcher is available as `proofline match`.

No reachability engine, exploit runner, or accuracy claim exists yet.

## First command

Install the project in a Python 3.10+ environment, then match a lock file against a locally supplied OSV JSON document:

```bash
python -m pip install -e .
proofline match --lock-file examples/requirements.txt --osv examples/osv.json --out findings.jsonl
```

Supported lock file formats: `requirements.txt` (exact pins), `poetry.lock`, `uv.lock`, pip-tools output, and pip freeze output. The OSV document must contain a `vulns` array. Output is newline-delimited OVF: each line is one record that can be validated against the OVF schema. OSV version ranges are interpreted for simple `introduced`/`fixed` ranges; unsupported range formats are reported as `unknown`. Reachability is always `not_assessed` and verification is always `not_attempted`.

## Core rule

A dependency match is not proof of reachability. A static call path is not proof of exploitability. Reports preserve uncertainty and keep these claims separate.

## Safety boundary

Verification runs are intended for local projects and intentionally vulnerable fixtures under the operator's control. Network access is disabled by default for verification. PROOFLINE will not treat testing an external target as a normal workflow.

## Development

See [`docs/MVP.md`](docs/MVP.md) for scope, terminology, and acceptance criteria. The OVF format is a draft and may change before a stable release. Contributions are covered by [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

PROOFLINE is licensed under the Apache License 2.0. See [`LICENSE`](LICENSE).
