# Build and development

## Prerequisites

- Stable Rust and Cargo (locally validated with Rust 1.91).
- A C compiler for the bundled SQLite library.
- macOS for real Endpoint Security captures and future native collector tests.

```bash
rustup component add rustfmt clippy
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo run -p flowveil -- doctor
cargo run -p flowveil -- demo --format json
```

`Cargo.lock` is committed for reproducible CLI dependency resolution. Ordinary
commands process local files without privileged access. The Python prototype has
been removed after migrating its inventory, storage, CLI, and regression coverage
to Rust. Existing schema 1.0 events and prototype SQLite stores remain readable.

## Repository map

```text
apps/flowveil-cli/       CLI and end-to-end tests
crates/flowveil-events/  Typed observations and validation
crates/flowveil-collectors/ Import adapters and application inventory
crates/flowveil-storage/ SQLite store
crates/flowveil-detection/ Correlation rules
samples/                Synthetic JSONL and eslogger fixtures
.github/workflows/      Linux and macOS Rust CI
docs/                   Architecture, schema, CLI, and collection guides
```

## Validation scope

Unit tests cover process identity, source-session separation, event sequence
resets/gaps, metadata minimization, failure outcomes, path boundaries, existing
connection traffic, transactional rollback, idempotent replay, and inventory.
CLI tests exercise JSONL → SQLite → audit/timeline, invalid arguments, missing
databases, and atomic normalization without overwriting files. Resource tests
exercise exact byte/count boundaries, large raw metadata, SQLite records created
externally, normalized-output growth, and database-full rollback. They verify
that limit violations do not produce successful partial reports or outputs.

Synthetic eslogger fixtures test the adapter contract; they are not a claim of
successful live macOS collection. CI on macOS validates portable Rust code and
fixtures without installing a privileged system extension. Follow the
[macOS guide](macos-collection.md) for the remaining real-host acceptance work.

## Release status

Flowveil is pre-release. Signing, native collector permissions, event coverage,
retention, evidence integrity, and reproducible release artifacts need further
work before deployment as an endpoint product.

## Local resource smoke check

A single Linux x86_64 run with Rust 1.91 and an optimized release binary used
15,000 synthetic events (7,938,890 encoded bytes). The input cycled the three
bundled events, assigned unique `bench-000000`-style IDs and sequential source
sequence numbers, and retained the fixture timestamps. Output was discarded.
Peak RSS was measured with `/usr/bin/time`; these are observations, not a fixed
memory guarantee or measurements of native collection.

| Command path | Elapsed time | Peak RSS |
| --- | --- | --- |
| JSONL audit, JSON report | 0.24 s | 26.9 MiB |
| JSONL timeline, JSON report | 0.19 s | 26.9 MiB |
| JSONL → SQLite import | 0.25 s | 26.0 MiB |
| SQLite audit, JSON report | 0.25 s | 29.7 MiB |

The release executable was 4,058,872 bytes with bundled SQLite. The resulting
history database was 11,505,664 bytes. Lowering `--max-events` to 14,999 caused
exit code 2 with zero report bytes. Real captures, larger attributes, different
machines, and different finding counts will change these results.
