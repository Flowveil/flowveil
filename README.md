# Flowveil

**Evidence-first, local-only application privacy auditing.**

Flowveil v0.1 is an experimental CLI, read-only filesystem application inventory,
SQLite event store, and deterministic rule engine for auditing **previously
collected JSONL events**. It does **not** currently monitor live network traffic
or file access, and it does not claim to prove exfiltration.

## Rust core (under development)

The long-term implementation is a Rust workspace. It currently provides a typed
event model, platform Collector interface, deterministic candidate detection,
and a CLI capable of auditing imported JSONL events. It does **not** yet
provide live OS collectors, a database backend, or AI investigation.

```bash
cargo test --workspace
cargo run -p flowveil -- demo --format json
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl
```

See [ADR-0001](docs/adr/0001-rust-runtime-auditing-architecture.md) for
architecture decisions and security invariants.

## Python prototype (compatibility reference)

## Quick start

Requires Python 3.10+; no runtime third-party dependencies.

```bash
python3 -m pip install -e .
flowveil demo
flowveil scan --format json
flowveil ingest --events samples/synthetic-events.jsonl --db /tmp/flowveil-events.sqlite
flowveil audit --db /tmp/flowveil-events.sqlite --format json
flowveil audit --events samples/synthetic-events.jsonl --format json
flowveil audit --events samples/synthetic-events.jsonl --app com.example.editor
python3 -m unittest discover -s tests -v
```

Or run without installation:

```bash
PYTHONPATH=src python3 -m flowveil.cli demo
```

## Privacy and evidence model

- Everything runs locally; the prototype makes no outbound requests.
- `scan` enumerates common application directories only; it cannot verify
  whether an application is safe, identify its actual permissions, or observe
  what it has transmitted.
- `ingest` is idempotent by event ID and stores event payloads locally in SQLite.
- Input is a newline-delimited sequence of JSON events (`schema_version: 1.0`).
- The only rule, `FV-PRIV-001`, correlates a high-sensitivity file access
  (`read` or `open`) with a subsequent outbound network connection from the
  **same process instance** within 30 seconds (configurable).
- This is a *candidate finding*, not confirmation that any content was uploaded.
- `process_instance_id` must be assigned by a trusted collector from an
  actual process identity, not copied from a recyclable PID.
- Event resources can contain sensitive paths or domains. Collectors should
  minimize and redact them; users should protect raw JSONL accordingly.

## Roadmap

1. macOS read-only application inventory and snapshot scanner.
2. Signed Network Extension + optional privileged background collector,
   subject to user consent and required Apple entitlements.
3. Endpoint Security event collector and stronger process attribution.
4. More privacy rules, independent evidence validation, opt-in AI explanation.

The input schema is provisional; compatibility guarantees will be defined
before the first stable release.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
