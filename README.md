# Flowveil

**What did your AI agent do on your computer?**

You asked an agent to edit a README. Did a helper also read a file outside
the project? Did the same process send data afterward? Flowveil puts file
activity, processes, and network observations on a local timeline so you
can check the evidence for yourself.

Flowveil follows processes across agents and other applications. It runs
locally in Rust without an account or model calls. You can exclude routine
file activity before saving a report.

[Replay four synthetic agent sessions](docs/agent-audit-pilot.md) to see
how a sensitive read differs from a possible network transfer.

> **Early-stage software:** Linux x86_64 command capture is experimental and
> observes a command you launch and its descendants. macOS supports sampled
> process snapshots and offline `eslogger` imports. A candidate
> finding is not proof that a file was uploaded.

## Start here

Download a development binary from the [binary packages workflow](docs/downloads.md),
or build from source below. Linux packages are static. macOS packages support
live snapshots and offline analysis. No installer or database setup is needed
to try a package.

Install a [Rust toolchain](https://www.rust-lang.org/tools/install), then:

```bash
cargo build --workspace --locked
cargo run -p flowveil -- doctor
cargo run -p flowveil -- demo --format json
cargo run -p flowveil -- timeline --events samples/synthetic-events.jsonl
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl --format json
```

For a local binary:

```bash
cargo install --path apps/flowveil-cli --locked
flowveil --help
```

The bundled samples are synthetic. No privileged access or database setup is
needed for these commands.

For a portable Linux executable, see the [single-file musl build](docs/development.md#single-file-linux-build).
That binary includes command capture and SQLite and needs no dynamic C library
or Rust installation on the destination machine.

## A lightweight personal tool

The default workflow is an on-demand audit followed by an inspectable report.
Linux command capture starts only the requested command and its descendants,
with an explicit time limit. Data stays local, and collection favors necessary metadata. Running an
audit must not require an account, a server, a background daemon, or an AI model.

SQLite is an optional way to retain and query local events. It is embedded in the
binary and requires no separate database service. The current CLI opens it only
when a database command is explicitly selected:

```bash
flowveil ingest --events samples/synthetic-events.jsonl --db events.sqlite
flowveil timeline --db events.sqlite
```

Importing the same events again is idempotent; conflicting event IDs reject the
whole import. JSONL audits work without this step. Automatic history retention
and continuous background collection are not enabled.

Commands default to at most 20,000 events and 16 MiB of encoded input, with a
256 KiB per-record cap. Candidate finding data has a separate 16 MiB budget,
checked before repeated evidence identities are copied; `--max-finding-bytes`
changes it explicitly. Normalized output is also capped at 16 MiB. SQLite writes
cap the main history file at 128 MiB; temporary journal space is additional.
Exceeding a limit fails explicitly, without publishing a partial report or
silently deleting older evidence. See [CLI resource limits](docs/cli.md#resource-limits)
for overrides. These are input and storage bounds, not a fixed process-memory
quota. Batch audit still retains admitted events for chronological correlation;
native command capture has cancellation tests, but tracing adds workload-dependent
overhead and is intended for short diagnostic sessions.

## What works today

| Capability | Status |
| --- | --- |
| Versioned events with process context, provenance, and outcomes | Implemented; reads schema 1.0 and 1.1 |
| JSONL import and local SQLite storage | Implemented in Rust |
| Application directory inventory | Implemented; does not assess trust |
| Process, file, and network event timeline | Implemented for imported and recorded events |
| macOS activity dashboard | Experimental snapshots of a selected PID and descendants, with file, endpoint and process charts |
| File allowlists | Opt-in rules for watch, record and normalize, applied before output |
| Offline macOS `eslogger` normalization | Experimental; exec, fork, exit, open |
| Sensitive file reads | Successful reads with positive byte counts, even without network activity |
| Sensitive-file → outbound-connection correlation | Implemented |
| Sensitive-file → outbound-byte observation correlation | Implemented; accepts events on existing connections |
| Offline HTML evidence report | Implemented; linked findings, filters, metadata, process and coverage views |
| Explicit capability gaps and candidate evidence references | Implemented |
| Native macOS Endpoint Security / Network Extension collectors | Planned |
| Linux x86_64 command capture | Experimental; selected file/socket syscalls, bounded lifetime, private recording bundle |
| Independent evidence verification and optional AI investigation | Planned |

The eslogger adapter does not generate network events, infer actual reads from
file opens, or assign bundle ownership to helper processes. It uses executable
paths as application identifiers and records parent relationships separately.

## Record a Linux command

On Linux x86_64 (GNU or musl) with kernel 5.6+ and permission to inspect an owned command:

```bash
flowveil record --output capture --duration 30 -- /path/to/your/command --its-option
flowveil audit --capture capture --sensitive-path /absolute/private/path --format json
flowveil timeline --capture capture --limit 20
flowveil report --capture capture --sensitive-path /absolute/private/path --output report.html
```

This creates a private directory with `events.jsonl` and `session.json`; no
SQLite import is required. `report` creates a private HTML file you can open
locally to inspect findings, linked events, processes and coverage. It embeds
its own assets and makes no network requests. The command is noninteractive and its output goes to
stderr. The deadline, Ctrl+C, or a task limit terminates the launched command
tree and records why the session ended. Event/byte budget or I/O failures discard
the temporary recording. Existing outputs are never replaced.

![Offline evidence report using the bundled synthetic example](docs/assets/evidence-report.png)

The report above uses the bundled synthetic example. Its findings remain
candidates and link directly to the observations that produced them.

The collector records paths, process identities, endpoints and byte counts. It
does not retain file contents, network payloads, arguments or environment
variables. It traces selected syscalls, not every way a program can access data;
see [Linux coverage and limits](docs/linux-collection.md).

## Work with macOS observations

Watch a running agent by its process ID. Replace `12345` with an owned PID.

```bash
flowveil watch --pid 12345 --duration 300 --output activity \
  --allowlist samples/agent-allowlist.json
```

Open `activity/index.html` locally while the command runs. The English dashboard
shows observed open files, established TCP endpoints and process counts over
time. It does not inspect chat or file contents. A snapshot cannot tell which
prompt caused an action, whether a file was read, or what was transmitted.
See [watch and file exclusions](docs/cli.md#watch-a-running-process-on-macos).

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
Owned Linux command / JSONL / offline platform logs
          ↓
Rust event validation and normalization
          ├── Optional local SQLite history
          ├── Chronological timeline
          └── Deterministic rules + explicit path policy
                       ↓
             Local HTML / JSON / text report
             Candidate findings, linked events, coverage limits
```

The common event model and detection engine are independent of OS APIs. Native
collectors use the event stream interface. Future AI investigation
will consume bounded, read-only evidence rather than modify observations.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Crate boundaries and data flow |
| [Development](docs/development.md) | Build, test, and repository layout |
| [CLI](docs/cli.md) | Commands and examples |
| [Evidence report](docs/evidence-report.md) | Standalone local HTML, interpretation and privacy |
| [Agent audit pilot](docs/agent-audit-pilot.md) | Replay four synthetic sessions and compare reads with network correlations |
| [Event schema](docs/events.md) | Identity, provenance, outcomes, and compatibility |
| [Linux command capture](docs/linux-collection.md) | Record, inspect, cancellation, privacy and coverage |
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
add evidence integrity and retention controls. Broader Linux coverage and optional AI
investigation follow the common event model.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [CONTRIBUTING](CONTRIBUTING.md).
