# Build and development

## Prerequisites

- Stable Rust and Cargo (locally validated with Rust 1.91 and 1.100).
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

A baseline run at commit `224d6db` on Linux x86_64 with Rust 1.91 and an optimized release binary used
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

With database schema 2, a later local run used 30,000 events in two 15,000-event
imports built the same way. Each import took 0.94–0.95 s at about 26.4 MiB peak RSS.
The first 20-event database page used 5.95 MiB; the next used 5.77 MiB. Both were
below the timer's 0.01 s resolution. The history was 33,423,360 bytes and the
release executable 4,190,656 bytes. An unfiltered audit retained the 20,000-event
limit: it returned exit code 2 and zero report bytes, using about 32.1 MiB.
These page measurements preceded capture-wide coverage aggregation; later
collector/report changes need their own measurements. Added identity checks and
indexes increase import work, while pages no longer materialize the whole history.

After capture context was included, the same 20-event page summarized its full
30,000-event capture in 0.42 s at 7.12 MiB peak RSS. The extra work scans indexed
metadata to retain coverage from other applications; the report still contains
only 20 event payloads. This is a separate single-run observation on the same host.

The Linux x86_64 GNU collector library now has real, command-owned `ptrace`
regressions. These require Linux 5.6 or newer and permission to use
`pidfd_getfd` on an owned tracee. They run only temporary test programs,
`/bin/sh`, `/bin/true`, `/bin/sleep`, and loopback sockets. They cover file and
socket metadata, descriptor reuse, existing connections, UDP, threads,
non-leader exec, forks, failed operations, cancellation, deadlines, task
limits, stalled consumers, and cleanup without reaping unrelated children.
Payload, argument and environment markers are asserted absent from events;
metadata queries must leave file offsets and queued socket data unchanged.
This is an on-demand diagnostic collector, not a passive system-wide monitor.
The public CLI and recording bundle workflow are being integrated separately.
