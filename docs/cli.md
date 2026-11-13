# CLI reference

Build with `cargo build --workspace --locked`, or install with
`cargo install --path apps/flowveil-cli --locked`. Use `cargo run -p flowveil --`
in place of `flowveil` while developing. Python is no longer required.

| Command | Purpose |
| --- | --- |
| `demo [--format json]` | Audit bundled synthetic events |
| `doctor [--format json]` | Report implemented capabilities; does not probe native permissions |
| `scan [--root PATH] [--format json]` | Inventory application directory entries; `--root` is repeatable |
| `normalize --input PATH --output PATH --session ID [--synthetic]` | Convert an offline eslogger capture to schema 1.1 JSONL |
| `ingest --events PATH --db PATH [--format json]` | Atomically import JSONL into SQLite |
| `audit --events PATH` / `audit --db PATH` | Audit exactly one event source |
| `timeline --events PATH` / `timeline --db PATH` | Display ordered observations |

## Audit

```bash
flowveil audit --db events.sqlite --app com.example.editor --window 30 --format json
flowveil audit --events events.jsonl --sensitive-path /Users/example/.ssh --format json
```

`--window` accepts 1–3600 seconds. `--sensitive-path` is repeatable and must be
absolute, with no `..` components. It classifies the exact file or descendants
of a directory using path components; it does not resolve symlinks or alter
stored events. The report records the selected policy and the basis for each
finding. Imported `sensitivity=high` annotations are also recognized.

`--app` matches the exact stored application ID. For the eslogger adapter this
is an executable path, for example
`/Applications/Example.app/Contents/MacOS/Example`. It does not automatically
include helper executables or child processes. Rules correlate only within one
process instance and source session. Network byte events can refer to existing
connections, but they must be provided by another event source.

JSON reports include findings, evidence references, coverage, and policy.
Empty findings are not a clean bill of health. A candidate does not change the
command's exit status.

## Timeline

```bash
flowveil timeline --db events.sqlite --app com.example.editor --format json
flowveil timeline --events events.jsonl --process captureA:101:2 --limit 20
```

Sorting uses parsed timestamps and event IDs. `--process` selects an instance
ID, not a reusable PID. There is no implicit event limit. An explicit `--limit`
must be positive; JSON reports include the full matching count and whether the
result was truncated. Both timeline and audit currently load matching records
into memory.

## Import and replay

```bash
flowveil normalize --input capture.json --output events.jsonl --session captureA
flowveil ingest --events events.jsonl --db events.sqlite
```

Normalization accepts consecutive JSON objects, including pretty-printed
eslogger output. Supported event kinds are `exec`, `fork`, `exit`, and `open`.
Unsupported kinds, missing identity fields, malformed/truncated input, and
repeated or decreasing global sequences fail explicitly. No partial destination
is published on parse failure, and an existing output is never overwritten.

The session ID accepts ASCII letters, digits, hyphens, and underscores. Use a
unique ID for each original capture, one host, one boot, and one eslogger run.
Reuse it only for replay of that same capture. Use `--synthetic` for generated
fixtures. Observed sequence gaps are retained but do not measure total loss.

SQLite imports validate the whole JSONL input before opening the store, then
insert in one transaction. Identical replays add no events; conflicting event
IDs roll back the entire import. Read-only commands never create missing stores.
The old prototype's event table and schema 1.0 payloads remain readable.

## Exit codes

`0` indicates success (including candidate findings). `2` indicates invalid
arguments, malformed observations, conflicting evidence, or execution failure.
`--help` and `--version` are supported.
