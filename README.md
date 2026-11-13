# Flowveil

**Local-first runtime security auditing in Rust, with evidence you can inspect.**

*Unveil the Unseen.*

Flowveil helps investigate what applications and processes do at runtime. It
connects process identities, sensitive file activity, and outbound network
observations into reproducible candidate findings with event references.

The implementation is a Rust workspace: a CLI, typed events, collector adapters,
local SQLite storage, and deterministic detection. Collection and detection do
not require an AI model. Optional AI investigation is a future capability.

> **Early-stage software:** Flowveil currently audits imported observations.
> It can normalize offline macOS `eslogger` captures, but does not yet install a
> native collector or monitor live process, file, or network activity. A candidate
> finding is not proof that a file was uploaded.

## Start here

Install a [Rust toolchain](https://www.rust-lang.org/tools/install), then:

```bash
cargo build --workspace --locked
cargo run -p flowveil -- doctor
cargo run -p flowveil -- demo --format json
cargo run -p flowveil -- ingest --events samples/synthetic-events.jsonl --db events.sqlite
cargo run -p flowveil -- timeline --db events.sqlite
cargo run -p flowveil -- audit --db events.sqlite --format json
```

For a local binary:

```bash
cargo install --path apps/flowveil-cli --locked
flowveil --help
```

The bundled samples are synthetic. No privileged access is needed for these
commands. Importing the same events again is idempotent; reusing an event ID
with different evidence rejects and rolls back the entire import.

## What works today

| Capability | Status |
| --- | --- |
| Versioned events with process context, provenance, and outcomes | Implemented; reads schema 1.0 and 1.1 |
| JSONL import and local SQLite storage | Implemented in Rust |
| Application directory inventory | Implemented; does not assess trust |
| Process, file, and network event timeline | Implemented for imported events |
| Offline macOS `eslogger` normalization | Experimental; exec, fork, exit, open |
| Sensitive-file → outbound-connection correlation | Implemented |
| Sensitive-file → outbound-byte observation correlation | Implemented; accepts events on existing connections |
| Explicit capability gaps and candidate evidence references | Implemented |
| Native macOS Endpoint Security / Network Extension collectors | Planned |
| Linux native collection | Planned |
| Independent evidence verification and optional AI investigation | Planned |

The eslogger adapter does not generate network events, infer actual reads from
file opens, or assign bundle ownership to helper processes. It uses executable
paths as application identifiers and records parent relationships separately.

## Work with macOS observations

The [macOS collection guide](docs/macos-collection.md) describes how a developer
can capture events manually on a Mac and import them. The adapter is useful for
validating the model before building native integrations; Apple's eslogger
output is not a stable production protocol.

Try the synthetic capture on macOS or Linux:

```bash
cargo run -p flowveil -- normalize \
  --input samples/synthetic-eslogger.json \
  --output normalized.jsonl --session synthetic-example --synthetic
cargo run -p flowveil -- timeline --events normalized.jsonl --format json
```

`normalize` creates a new file and never overwrites an existing one. It removes
command arguments and environment variables and preserves the selected metadata.
Existing files in the source capture are not modified.

For user-defined sensitive resources:

```bash
flowveil audit --db events.sqlite --sensitive-path /Users/example/.ssh --format json
```

Path policy is evaluated separately from stored events. Rules correlate within
the same application, process instance, capture session, and time window.
Explicitly failed or attempted operations are excluded. Unknown outcomes remain
visible as uncertain observations; no finding implies that transfer was verified.

## Architecture

![Flowveil architecture](docs/assets/architecture.svg)

```text
JSONL / offline platform logs
          ↓
Rust event validation and normalization
          ↓
Local SQLite store / chronological timeline
          ↓
Deterministic rules + explicit path policy
          ↓
Candidate findings, event references, coverage limitations
```

The common event model and detection engine are independent of OS APIs. Native
collectors will plug into the event stream interface. Future AI investigation
will consume bounded, read-only evidence rather than modify observations.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Crate boundaries and data flow |
| [Development](docs/development.md) | Build, test, and repository layout |
| [CLI](docs/cli.md) | Commands and examples |
| [Event schema](docs/events.md) | Identity, provenance, outcomes, and compatibility |
| [macOS collection](docs/macos-collection.md) | Manual captures and native collector acceptance criteria |
| [Security model](docs/security-model.md) | Evidence limits and data handling |
| [Architecture decision](docs/adr/0001-rust-runtime-auditing-architecture.md) | Rust architecture decisions |

## Why Flowveil?

*Flow* is the movement of execution and information; *veil* is the activity hidden
behind application boundaries. The goal is to make that behavior observable,
understandable, and verifiable.

**CLI-first · Local-first · Cross-platform core · Evidence-first · AI optional**

Current audit commands make no outbound requests. Logs can contain sensitive
paths and identities. Incomplete coverage must never be interpreted as proof of
safety.

## Roadmap

Next: validate real macOS captures, implement entitled native process/file and
network collectors, correlate helper processes with explicit attribution, and
add evidence integrity and retention controls. Linux collectors and optional AI
investigation follow the common event model.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [CONTRIBUTING](CONTRIBUTING.md).
