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

## Single-file Linux build

The x86_64 musl target includes native command capture and bundled SQLite in a
static PIE executable. It needs no Rust installation or dynamic C library on the
destination machine. Capture still requires the kernel and permissions described
in the [Linux guide](linux-collection.md); static linking does not bypass them.

On a Linux build host with `musl-gcc` installed (the `musl-tools` package on
Debian/Ubuntu):

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build -p flowveil --release --locked --target x86_64-unknown-linux-musl
target/x86_64-unknown-linux-musl/release/flowveil doctor --probe
```

Set the C compiler for bundled SQLite; leave Rust's target linker at its default
so it uses the toolchain's self-contained startup objects and runtime. CI runs
the full workspace test suite as musl executables, including actual command
capture, in addition to the native Linux and portable macOS jobs.

A local Rust 1.100 release build was 5,073,952 bytes before stripping. ELF
inspection found no interpreter or required shared libraries. The static binary
successfully recorded another instance of itself running `--version`, producing
three observations with zero detected metadata omissions. This small launch
check took 0.02 s at 2.16 MiB maximum RSS; it is not a general capture-memory
bound. The same executable passed the offline browser checks described below.

## Repository map

```text
apps/flowveil-cli/       CLI and end-to-end tests
crates/flowveil-events/  Typed observations and validation
crates/flowveil-collectors/ Scoped native capture, import adapters, inventory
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

Flowveil is pre-release. The [binary packages workflow](downloads.md) produces
archives with checksums, source metadata, documentation and dependency notices.
It builds and smoke-checks the extracted Linux static and native macOS packages.
Signing/notarization, broader native permission and event-coverage validation,
and reproducible compilation remain unfinished.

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

The Linux x86_64 (GNU or musl) collector library now has real, command-owned `ptrace`
regressions. These require Linux 5.6 or newer and permission to use
`pidfd_getfd` on an owned tracee. They run only temporary test programs,
`/bin/sh`, `/bin/true`, `/bin/sleep`, and loopback sockets. They cover file and
socket metadata, descriptor reuse, existing connections, UDP, threads,
non-leader exec, forks, failed operations, cancellation, deadlines, task
limits, stalled consumers, and cleanup without reaping unrelated children.
Payload, argument and environment markers are asserted absent from events;
metadata queries must leave file offsets and queued socket data unchanged.
This is an on-demand diagnostic collector, not a passive system-wide monitor.
The `record` CLI publishes a private events/manifest bundle. CLI regressions
exercise real file-to-loopback correlation, existing connections, cancellation,
cutoffs, permissions, output races, corruption and budget rollback. After a
cancellation race was reproduced, termination was switched to stable process
handles and queued stops are skipped during cleanup; 100 consecutive focused
cancellation/task-limit runs are used to check the fix.

A release-build command-capture measurement on the same Linux host used an
optimized Rust program that opened one 10,000-byte temporary file and issued
10,000 one-byte reads. `/usr/bin/time -v` measured the whole command invocation
(maximum RSS is a peak across the command tree, not summed concurrent memory).
The single release binary was 4,831,936 bytes, including bundled SQLite.

| Operation | Elapsed seconds | Maximum RSS | Evidence |
| --- | ---: | ---: | --- |
| Record `/bin/true` | 0.032 | 3.92 MiB | Natural exit |
| Untraced 10,000 reads | 0.0035 | 1.90 MiB | Baseline dominated by launch overhead |
| Record 10,000 reads | 3.455 | 4.00 MiB | 10,019 events, 8,052,737 encoded bytes, zero detected metadata omissions |
| Audit that recording | 0.076 | 21.74 MiB | Complete bounded input |
| Timeline first 20 recording events | 0.077 | 21.72 MiB | Whole bundle validated before paging |

This deliberately syscall-heavy microbenchmark demonstrates substantial tracing
overhead, despite bounded collector memory. It is not representative of all
applications and is not a low-overhead monitoring claim. JSONL/bundle timeline
pages still validate and retain the admitted input; indexed SQLite history has
different page-loading behavior and currently does not import the separate
recording manifest.

The fixed per-stop wait was subsequently replaced with short adaptive polling:
brief spins/yields for a just-resumed command, then a 1 ms sleep after sustained
inactivity. Three runs of the same 10,000-read program took 0.714, 0.581 and 0.654
seconds, all with 10,019 events and zero detected metadata omissions. Maximum
RSS was 4.01–4.02 MiB. A three-second sleeping command consumed 0.01 seconds user
CPU and under the timer's 0.01-second system-CPU resolution. These measurements
show reduced artificial wait latency, not negligible ptrace overhead; the
untraced baseline remains much faster.

A separate lifecycle stress fixture exposed a real ordering failure: a child
could finish before its creator notification was handled, making a later
executable lookup fail. Holding the child's initial stop until that notification
fixes the race. A deterministic regression delays the real parent notification
while a short-lived child would otherwise exit; another kills the creator first
and checks explicit missing context without a stranded child. After the fix,
30 runs of 32 children each creating a grandchild retained all 65 process
lifetimes, 64 parent links and 256 file operations per run. Another 30 runs of
32 concurrent threads retained one process identity and the expected 256 file
operations. Both workloads reported zero detected metadata omissions on this
host; these controlled fixtures do not establish complete coverage of arbitrary
programs.

Another fixture leaves eight file-reading threads active while its main thread
returns or raises SIGTERM. It reproduced stale-stop `ESRCH` failures and, after
that case was handled, a disappearing `/proc` entry. The collector now verifies
that a missing task stop is gone, records an omission and drains its terminal
status. A deterministic regression kills an owned stopped process before its
queued syscall metadata is consumed; it also checks that unavailable metadata
for a still-stopped process is not treated as an exit. One hundred normal-exit
and one hundred signal-exit runs then retained their earlier events and matched
the untraced exit status. Non-leader exec may similarly disclose one omitted
stop from the destroyed leader; the lifecycle assertions still require one
process identity and the correct task and exit counts.

A 13-thread fixture exposed starvation in global-only `waitpid(-1)` polling:
eleven threads repeatedly opened/read a temporary file while another tried to
exec `/bin/true` after a two-millisecond delay. The untraced program exited in
about 8 ms; one traced run hit a one-second cutoff, and a longer run completed
in 3.887 seconds after 11,352 events. Polling one rotating known task before the
global wait kept both discovery and per-task progress, with at most one extra
wait syscall per iteration and no new event queue. Thirty runs of the same
fixture then completed with an 18 ms median and 34 ms maximum, preserving one
process instance, two exec observations and one final exit. This controlled
scheduling result does not remove tracing overhead or guarantee target timing.
The native regression also checks that a ready exec is not held behind thousands
of unrelated file-loop observations.

A separate C fixture creates a private thread descriptor table and tests reads
after the group leader has released its file table. The native regression probes
thread-pidfd support and prints which branch it validated. On the local Linux
5.10 host, both cases retain process identity and exit status while explicitly
reporting unavailable descriptor metadata; the deadline still terminates the
remaining thread. On a supporting kernel, the same test requires all ten file
opens and ten one-byte reads to be attributed to the actual thread. CI retains
this capability output with successful test results so the newer-kernel branch
cannot be confused with fallback coverage.

## Offline report checks

The HTML viewer is plain embedded CSS and JavaScript; building or running
Flowveil does not require Node, npm, Playwright or a browser installation.
`cargo test` checks report/evidence parity, exact integer serialization, inert
untrusted markup, private output, no-clobber publication and rollback.

An optional real-browser check lives in `tools/test-report-browser.cjs`. CI runs
it with Playwright 1.65.0 and Chromium, installing test tools only into the
runner's temporary directory. To run it locally, install those tools separately
and point `NODE_PATH` at them:

```bash
cargo build -p flowveil --locked
npm install --prefix /tmp/flowveil-browser-tools --ignore-scripts --no-audit --no-fund playwright@1.65.0
/tmp/flowveil-browser-tools/node_modules/.bin/playwright install chromium --only-shell
NODE_PATH=/tmp/flowveil-browser-tools/node_modules node tools/test-report-browser.cjs target/debug/flowveil
```

The check creates its own temporary fixtures and reports, including a generated
cutoff envelope. That fixture tests portable context rendering; it is not
native collection evidence. Interactions cover linked events, metadata dialogs,
application/search/type/process filters, keyboard tabs, mobile widths, exact
64-bit values, empty filtered cutoff context and 10,019-event pagination. It
rejects page errors and HTTP requests. Screenshots and measured browser timing
are retained in the printed artifact directory. Local inspection also used a
real 10,019-event Linux recording: only 50 timeline rows were rendered at once.

## Rebuild the offline charts

The CLI embeds a pinned Apache ECharts build from
`apps/flowveil-cli/src/report/echarts.min.js`. Normal Rust builds and report
viewing use the checked-in asset. To regenerate it after changing the chart
modules or updating the pinned dependencies, run the following from the root.

```sh
cd tools/charts
npm ci --ignore-scripts
npm run build
```

Review the lockfile, version banner, and upstream notices together. The build
script includes the notices in the asset and rejects unsafe script terminators.
Rebuild the CLI before running the Chromium checks. The browser tests exercise
time windows, process and resource filters, and offline report navigation.
